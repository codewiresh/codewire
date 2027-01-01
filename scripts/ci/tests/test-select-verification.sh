#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SELECTOR="$ROOT/scripts/ci/select/select-verification.sh"
WORKFLOW="$ROOT/.gitea/workflows/ci.yaml"
# shellcheck source=scripts/ci/verify/side-by-side.sh
source "$ROOT/scripts/ci/verify/side-by-side.sh"
# shellcheck source=scripts/ci/setup/cpu-share.sh
source "$ROOT/scripts/ci/setup/cpu-share.sh"
CLI_RELEASE_WORKFLOW="$ROOT/.gitea/workflows/cli-release.yaml"
TMP_ROOT="$ROOT/.tmp"
mkdir -p "$TMP_ROOT"
TMP="$(mktemp -d "$TMP_ROOT/selector.XXXXXX")"
# Cases that need a path to exist create it in a private root and run the
# selector from there. Nothing is written into the checkout: policy parts run
# side by side, and a file that appeared in the real tree would be seen by
# every tree-reading check beside this one.
cleanup() {
  rm -rf "$TMP"
}
trap cleanup EXIT
# The path-rule cases classify against a Cargo workspace without crate edges,
# so each pins its path rules alone and no case changes when a manifest
# gains a dependency. The crate-graph cases run real Cargo on a fixture
# workspace with edges, and on this repository's.
EDGELESS_CARGO="$TMP/edgeless-cargo"
mkdir -p "$EDGELESS_CARGO"
cat > "$EDGELESS_CARGO/cargo" <<'EOF'
#!/usr/bin/env bash
[ "${1:-}" = metadata ] || { echo "edgeless cargo stub: unexpected cargo $*" >&2; exit 2; }
printf '{"packages":[]}\n'
EOF
chmod +x "$EDGELESS_CARGO/cargo"

# The one switch for what a push to main runs (main-push-switch.sh, owner
# decision 2026-10-20), as checked in. Every case below holds for either
# value: MAIN_PUSH_KIND is the kind token a push to main selects with it.
# Copies of the selector's tree with each value prove both behaviours.
MAIN_PUSH_SWITCH="$ROOT/scripts/ci/select/main-push-switch.sh"
case "$(sed -n 's/^MAIN_PUSH_RUNS_KIND_AND_DRY_RUN=//p' "$MAIN_PUSH_SWITCH")" in
  true) MAIN_PUSH_KIND=kind ;;
  false) MAIN_PUSH_KIND='' ;;
  *) echo 'main-push-switch.sh does not set MAIN_PUSH_RUNS_KIND_AND_DRY_RUN to true or false' >&2; exit 1 ;;
esac
selector_with_switch() {
  # VALUE -> a copy of the selector's tree whose switch is VALUE
  local root="$TMP/switch-$1"
  mkdir -p "$root/scripts/ci/select"
  cp "$ROOT/scripts/ci/select/select-verification.sh" "$ROOT/scripts/ci/select/main-push-switch.sh" \
    "$root/scripts/ci/select/"
  cp "$ROOT/rust-toolchain.toml" "$root/"
  sed -i "s/^MAIN_PUSH_RUNS_KIND_AND_DRY_RUN=.*/MAIN_PUSH_RUNS_KIND_AND_DRY_RUN=$1/" \
    "$root/scripts/ci/select/main-push-switch.sh"
  printf '%s\n' "$root/scripts/ci/select/select-verification.sh"
}
SELECTOR_KIND_ON="$(selector_with_switch true)"
SELECTOR_KIND_OFF="$(selector_with_switch false)"

selection_value() {
  sed -n 's/^selection=//p' <<<"$1"
}

selection_tokens() {
  local selection="$1"
  selection="${selection#|valid:v3|}"
  selection="${selection%complete|}"
  tr '|' '\n' <<<"$selection" | sed '/^$/d' | LC_ALL=C sort
}

expected_tokens() {
  tr ' ' '\n' <<<"$1" | sed '/^$/d' | LC_ALL=C sort
}

# The selector's own CI-script test rule. The path cases below expect
# ci_script_tests wherever it holds; ci_script_tests_cases pins its edges.
eval "$(awk '
  $0 == "ci_script_test_input() {" { capture = 1 }
  capture { print }
  capture && /^}$/ { exit }
' "$ROOT/scripts/ci/select/select-verification.sh")"
declare -F ci_script_test_input >/dev/null || {
  echo 'the selector has no CI-script test rule' >&2
  exit 1
}
# The same for the Kind tool tests that run with Edge (#3119 R8);
# kind_tools_cases pins its edges.
eval "$(awk '
  $0 == "kind_tool_test_input() {" { capture = 1 }
  capture { print }
  capture && /^}$/ { exit }
' "$ROOT/scripts/ci/select/select-verification.sh")"
declare -F kind_tool_test_input >/dev/null || {
  echo 'the selector has no Kind tool test rule' >&2
  exit 1
}

# The same for the artifact planner's suite (#3119 L3) and the repository
# checks' self-tests (#3119 L1); ci_plan_tests_cases and
# repo_check_self_tests_cases pin their edges.
for selector_rule in ci_plan_test_input repo_check_self_test_input static_guest_proof_input; do
  eval "$(awk -v rule="$selector_rule() {" '
    $0 == rule { capture = 1 }
    capture { print }
    capture && /^}$/ { exit }
  ' "$ROOT/scripts/ci/select/select-verification.sh")"
  declare -F "$selector_rule" >/dev/null || {
    echo "the selector has no $selector_rule rule" >&2
    exit 1
  }
done

# A path case selects the CI-script tests when one of its paths is their
# input, and the Kind tool tests when it selects Edge and one of its paths is
# theirs. The planner's suite and the
# repository checks' self-tests follow their own inputs the same way.
with_ci_script_tests() {
  local expected="$1" path
  shift
  if [[ " $expected " == *' policy '* && " $expected " != *' ci_script_tests '* ]]; then
    for path in "$@"; do
      if ci_script_test_input "$path"; then
        expected="$expected ci_script_tests"
        break
      fi
    done
  fi
  if [[ " $expected " == *' policy '* && " $expected " != *' ci_plan_tests '* ]]; then
    for path in "$@"; do
      if ci_plan_test_input "$path"; then
        expected="$expected ci_plan_tests"
        break
      fi
    done
  fi
  if [[ " $expected " == *' policy '* && " $expected " != *' repo_check_self_tests '* ]]; then
    for path in "$@"; do
      if repo_check_self_test_input "$path"; then
        expected="$expected repo_check_self_tests"
        break
      fi
    done
  fi
  if [[ " $expected " == *' edge_kind '* && " $expected " != *' kind_tools '* ]]; then
    for path in "$@"; do
      if kind_tool_test_input "$path"; then
        expected="$expected kind_tools"
        break
      fi
    done
  fi
  if [[ " $expected " == *' transport_pkg_codewire_vmm_guest_probe '* \
      && " $expected " != *' static_guest_proof '* ]]; then
    for path in "$@"; do
      if static_guest_proof_input "$path"; then
        expected="$expected static_guest_proof"
        break
      fi
    done
  fi
  printf '%s\n' "$expected"
}

assert_tokens() {
  local name="$1" expected="$2" output="$3" actual want selection
  if [[ " $expected " == *' policy '* ]] \
      && [[ " $expected " != *' policy_shell_omittable '* ]]; then
    expected="$expected policy_shell_omittable"
  fi
  if [[ " $expected " == *' policy '* ]] \
      && [[ " $expected " != *' ci_script_tests_omittable '* ]]; then
    expected="$expected ci_script_tests_omittable"
  fi
  if [[ " $expected " == *' policy '* ]] \
      && [[ " $expected " != *' ci_plan_tests_omittable '* ]]; then
    expected="$expected ci_plan_tests_omittable"
  fi
  if [[ " $expected " == *' policy '* ]] \
      && [[ " $expected " != *' repo_check_self_tests_omittable '* ]]; then
    expected="$expected repo_check_self_tests_omittable"
  fi
  if [[ " $expected " == *' edge_kind '* ]] \
      && [[ " $expected " != *' kind_tools_omittable '* ]]; then
    expected="$expected kind_tools_omittable"
  fi
  if [[ " $expected " == *' transport_pkg_codewire_vmm_guest_probe '* ]] \
      && [[ " $expected " != *' static_guest_proof_omittable '* ]]; then
    expected="$expected static_guest_proof_omittable"
  fi
  if [ "$(wc -l <<<"$output")" -ne 4 ] \
      || [ "$(sed -n '1p' <<<"$output")" != 'selector_version=v3' ] \
      || [[ "$(sed -n '2p' <<<"$output")" != classification=* ]] \
      || [[ "$(sed -n '3p' <<<"$output")" != selection='|valid:v3|'* ]] \
      || [[ "$(sed -n '4p' <<<"$output")" != required_local_mode=* ]]; then
    echo "${name}: routine selector output is not compact and versioned" >&2
    printf '%s\n' "$output" >&2
    exit 1
  fi
  case "$(sed -n '2s/^classification=//p' <<<"$output")" in
    changed|unchanged|unclassified|requested|release|scheduled) ;;
    *) echo "${name}: invalid classification" >&2; exit 1 ;;
  esac
  case "$(sed -n '4s/^required_local_mode=//p' <<<"$output")" in
    default|integration|kind|full) ;;
    *) echo "${name}: invalid required local mode" >&2; exit 1 ;;
  esac
  selection="$(selection_value "$output")"
  if [[ "$selection" != '|valid:v3|'* ]] || [[ "$selection" != *'|complete|' ]]; then
    echo "${name}: invalid selection envelope: ${selection:-missing}" >&2
    exit 1
  fi
  actual="$(selection_tokens "$selection")"
  want="$(expected_tokens "$expected")"
  if [ "$actual" != "$want" ]; then
    echo "${name}: token mismatch" >&2
    echo '--- expected' >&2
    printf '%s\n' "$want" >&2
    echo '--- actual' >&2
    printf '%s\n' "$actual" >&2
    exit 1
  fi
}

# Most cases below read only their own scratch files and fixtures that never
# change once made, so they are queued where they are declared and run side
# by side at the end (run_deferred_checks). A check that reads state another
# step changes runs in place. Slow checks are queued first.
DEFERRED_SLOW_CHECKS="$TMP/deferred-slow.checks"
DEFERRED_CHECKS="$TMP/deferred.checks"
: > "$DEFERRED_SLOW_CHECKS"
: > "$DEFERRED_CHECKS"
defer_check() {
  local command
  printf -v command '%q ' "$@"
  printf '%s\n' "$command" >> "$DEFERRED_CHECKS"
}
defer_slow_check() {
  local command
  printf -v command '%q ' "$@"
  printf '%s\n' "$command" >> "$DEFERRED_SLOW_CHECKS"
}

# The queued checks, at most VERIFICATION_TEST_JOBS at once (preflight sets
# 1: one after another), else the CI guest's share of the host
# (cpu-share.sh), else one per CPU. The first failure stops the rest and is
# printed last, with the check that failed.
DEFERRED_JOBS="${VERIFICATION_TEST_JOBS:-$(ci_cpu_share)}"
if [[ "${SELECT_VERIFICATION_DEFERRED_JOBS:-}" =~ ^[1-9][0-9]*$ ]]; then
  DEFERRED_JOBS="$SELECT_VERIFICATION_DEFERRED_JOBS"
fi
DEFERRED_JOBS="${DEFERRED_JOBS:-$(nproc)}"
run_deferred_checks() {
  local log="$TMP/deferred-checks.log" status=0 count
  count="$(cat "$DEFERRED_SLOW_CHECKS" "$DEFERRED_CHECKS" | wc -l)"
  cat "$DEFERRED_SLOW_CHECKS" "$DEFERRED_CHECKS" \
    | VERIFICATION_TEST_JOBS="$DEFERRED_JOBS" run_side_by_side > "$log" 2>&1 || status=$?
  grep -v -e '^==> .*: passed in [0-9]*s$' -e '^==> .*: not started, because ' "$log" || true
  [ "$status" -eq 0 ] || exit "$status"
  echo "${count} queued checks passed, at most ${DEFERRED_JOBS} at once"
}

# A path case queues itself, with the directory it runs the selector from.
run_paths_case() {
  # SELECTOR_CASE_ROOT runs the selector where the case's paths exist.
  defer_check paths_case "${SELECTOR_CASE_ROOT:-$PWD}" "$@"
}

paths_case() {
  local case_root="$1" name="$2" event="$3" ref="$4" opt_in="$5" expected="$6"
  shift 6
  local paths="$TMP/${name}.${BASHPID}.paths" output path
  for path in "$@"; do
    if [[ "$path" == *.sh ]] && [[ " $expected " != *' policy_shell '* ]]; then
      expected="$expected policy_shell"
      break
    fi
  done
  expected="$(with_ci_script_tests "$expected" "$@")"
  printf '%s\n' "$@" > "$paths"
  output="$(cd "$case_root" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
    PATH="$EDGELESS_CARGO:$PATH" GITHUB_EVENT_NAME="$event" GITHUB_REF="$ref" \
    KIND_E2E_OPT_IN="$opt_in" "$SELECTOR" "$paths")"
  assert_tokens "$name" "$expected" "$output"
}

run_present_paths_case() {
  defer_check present_paths_case "$@"
}

present_paths_case() {
  local name="$1" event="$2" ref="$3" opt_in="$4" expected="$5"
  shift 5
  local fixture_root="$TMP/${name}.${BASHPID}.repo" paths="$TMP/${name}.${BASHPID}.paths" output path
  expected="$(with_ci_script_tests "$expected" "$@")"
  mkdir -p "$fixture_root"
  for path in "$@"; do
    mkdir -p "$fixture_root/$(dirname "$path")"
    : > "$fixture_root/$path"
  done
  printf '%s\n' "$@" > "$paths"
  output="$(cd "$fixture_root" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
    PATH="$EDGELESS_CARGO:$PATH" GITHUB_EVENT_NAME="$event" GITHUB_REF="$ref" \
    KIND_E2E_OPT_IN="$opt_in" "$SELECTOR" "$paths")"
  assert_tokens "$name" "$expected" "$output"
}

assert_contract_field() {
  local name="$1" output="$2" field="$3" expected="$4" actual
  actual="$(sed -n "s/^${field}=//p" <<<"$output")"
  if [ "$actual" != "$expected" ]; then
    echo "${name}: expected ${field}=${expected}, got ${actual:-missing}" >&2
    exit 1
  fi
}

# --- Crate graph ------------------------------------------------------------
# A changed crate selects its workspace reverse dependents' tests. Real Cargo
# reads this fixture workspace, whose edges cover each dependency kind:
#
#   graph-api       -> graph-core   normal, inherited from the workspace table
#   graph-app       -> graph-api    normal; nothing depends on graph-app
#   udp-relay       -> graph-core   build (a transport crate)
#   graph-optional  -> graph-core   optional, renamed and platform-specific
#   graph-tests     -> graph-api    dev only
#   graph-downstream-> graph-tests  normal
#   graph-detached  -> graph-core   excluded from the workspace
#
# Every member takes codewire-workspace-hack as a dev-dependency, as the
# repository's do. The fixture's own toolchain file and Cargo configuration
# name things that do not exist: the selector must use neither.
graph_repo="$TMP/crate-graph.repo"
write_graph_crate() {
  local name="$1" dependencies="${2:-}" dev_dependencies="${3:-}"
  if [ "$name" != codewire-workspace-hack ]; then
    dev_dependencies="codewire-workspace-hack = { path = \"../codewire-workspace-hack\" }
${dev_dependencies}"
  fi
  mkdir -p "$graph_repo/crates/$name/src"
  printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\n\n%s\n\n[dev-dependencies]\n%s\n' \
    "$name" "$dependencies" "$dev_dependencies" > "$graph_repo/crates/$name/Cargo.toml"
  : > "$graph_repo/crates/$name/src/lib.rs"
}
mkdir -p "$graph_repo/.cargo"
cat > "$graph_repo/Cargo.toml" <<'EOF'
[workspace]
resolver = "2"
members = ["crates/*"]
exclude = ["crates/codewire-graph-detached"]

[workspace.dependencies]
codewire-graph-core = { path = "crates/codewire-graph-core" }
EOF
printf '[toolchain]\nchannel = "0.0.0-untrusted-candidate"\n' > "$graph_repo/rust-toolchain.toml"
printf '[build]\nrustc = "/nonexistent/untrusted-rustc"\n' > "$graph_repo/.cargo/config.toml"
write_graph_crate codewire-workspace-hack
write_graph_crate codewire-graph-core
write_graph_crate codewire-graph-api '[dependencies]
codewire-graph-core = { workspace = true }'
write_graph_crate codewire-graph-app '[dependencies]
codewire-graph-api = { path = "../codewire-graph-api" }'
write_graph_crate codewire-udp-relay '[build-dependencies]
codewire-graph-core = { path = "../codewire-graph-core" }'
write_graph_crate codewire-graph-optional "[target.'cfg(unix)'.dependencies]
core-renamed = { package = \"codewire-graph-core\", path = \"../codewire-graph-core\", optional = true }"
write_graph_crate codewire-graph-tests '' \
  'codewire-graph-api = { path = "../codewire-graph-api" }'
write_graph_crate codewire-graph-downstream '[dependencies]
codewire-graph-tests = { path = "../codewire-graph-tests" }'
write_graph_crate codewire-graph-detached '[dependencies]
codewire-graph-core = { path = "../codewire-graph-core" }'
git -C "$graph_repo" init -q

run_graph_case() {
  local name="$1" expected="$2" cargo_path="$3" output stderr="$TMP/$1.stderr"
  shift 3
  expected="$(with_ci_script_tests "$expected" "$@")"
  printf '%s\n' "$@" > "$TMP/${name}.paths"
  output="$(cd "$graph_repo" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
    PATH="${cargo_path:+$cargo_path:}$PATH" GITHUB_EVENT_NAME=pull_request \
    GITHUB_REF=refs/pull/1/head KIND_E2E_OPT_IN=false \
    "$SELECTOR" "$TMP/${name}.paths" 2>"$stderr")"
  assert_tokens "$name" "$expected" "$output"
}

graph_core='policy rust rust_pkg_codewire_graph_api rust_pkg_codewire_graph_app rust_pkg_codewire_graph_core rust_pkg_codewire_graph_optional rust_pkg_codewire_graph_tests transport transport_pkg_codewire_udp_relay'
graph_workspace='rust rust_curated_locks rust_workspace transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe'
# A leaf selects only itself.
run_graph_case graph_leaf 'policy rust rust_pkg_codewire_graph_app' '' \
  crates/codewire-graph-app/src/lib.rs
# A core crate selects every reverse dependent through normal, build, optional
# and platform-specific edges, transitively, in the family each one belongs
# to, and the dev-dependents of those. Not graph-downstream, which reaches the
# core only through graph-tests' dev-dependency, and not the detached crate.
run_graph_case graph_core "$graph_core" '' crates/codewire-graph-core/src/lib.rs
run_graph_case graph_core_manifest "$graph_core" '' crates/codewire-graph-core/Cargo.toml
# Another crate may compile a crate's test support (orchestration and the
# credential crates include codewire-platform-credentials/tests/support), so
# a test-only path still selects the reverse dependents.
run_graph_case graph_core_test_support "$graph_core" '' \
  crates/codewire-graph-core/tests/support/mod.rs
# A dev-dependency selects its dependent's tests and stops there.
run_graph_case graph_dev_dependent \
  'policy rust rust_pkg_codewire_graph_api rust_pkg_codewire_graph_app rust_pkg_codewire_graph_tests' '' \
  crates/codewire-graph-api/src/lib.rs
run_graph_case graph_dev_dependent_itself \
  'policy rust rust_pkg_codewire_graph_downstream rust_pkg_codewire_graph_tests' '' \
  crates/codewire-graph-tests/src/lib.rs
# Several changed crates select the union of their reverse dependents.
run_graph_case graph_union \
  "$graph_core rust_pkg_codewire_graph_downstream" '' \
  crates/codewire-graph-core/src/lib.rs crates/codewire-graph-tests/src/lib.rs
# The workspace-hack keeps its whole-workspace mapping, although every member
# dev-depends on it. Being only a dev-dependency, it builds into no release
# binary, so it runs no static guest reproducibility proof.
run_graph_case graph_workspace_hack "policy $graph_workspace" '' \
  crates/codewire-workspace-hack/Cargo.toml
# A crate the workspace does not list has no workspace dependents.
run_graph_case graph_detached 'policy rust rust_pkg_codewire_graph_detached' '' \
  crates/codewire-graph-detached/src/lib.rs
run_graph_case graph_deleted_crate 'policy rust rust_pkg_codewire_graph_gone' '' \
  crates/codewire-graph-gone/src/lib.rs
# A pull request that adds a crate (its manifest and source, with the root
# manifest and lockfile that take it in) selects Policy, whose repo rules
# require the crate's Kind suite row (kind-suite-rows). The Kind tool tests
# that held the rule before run on a pull request only with its Kind opt-in, so
# #3800 added a crate without a row and main failed later (#3814).
run_graph_case graph_new_crate \
  "contracts contracts_proto policy $graph_workspace rust_pkg_codewire_graph_app" '' \
  crates/codewire-graph-app/Cargo.toml crates/codewire-graph-app/src/lib.rs Cargo.toml Cargo.lock

# Non-Rust paths, the root manifest and the lockfile keep their rules and
# never read the graph: a Cargo that cannot run changes nothing for them.
failing_cargo="$TMP/failing-cargo"
mkdir -p "$failing_cargo"
printf '#!/usr/bin/env bash\necho "synthetic cargo failure" >&2\nexit 101\n' \
  > "$failing_cargo/cargo"
chmod +x "$failing_cargo/cargo"
run_graph_case graph_ignores_docs policy "$failing_cargo" docs/guide.md
run_graph_case graph_ignores_root_manifest \
  "contracts contracts_proto policy $graph_workspace" "$failing_cargo" \
  Cargo.toml Cargo.lock
run_graph_case graph_ignores_proto \
  'contracts contracts_proto go_consumer_interop go_support policy sdk_go sdk_python sdk_ts' "$failing_cargo" \
  proto/codewire/v1/api_key.proto
for name in graph_ignores_docs graph_ignores_root_manifest graph_ignores_proto; do
  if [ -s "$TMP/${name}.stderr" ]; then
    echo "${name}: a path outside crates/ read the crate graph" >&2
    cat "$TMP/${name}.stderr" >&2
    exit 1
  fi
done
# Without a graph a crate change fails closed to the whole workspace, whether
# Cargo fails or prints something that is not metadata, and says why. The
# static guest's reproducibility proof comes too: nothing bounds it.
assert_graph_warning() {
  local name="$1" expected
  for expected in "${@:2}" \
      'warning: the crate graph is unavailable; selecting the whole Rust workspace'; do
    grep -qF "$expected" "$TMP/${name}.stderr" || {
      echo "${name}: stderr lacks '${expected}'" >&2
      cat "$TMP/${name}.stderr" >&2
      exit 1
    }
  done
}
run_graph_case graph_cargo_fails "policy $graph_workspace rust_pkg_codewire_graph_app static_guest_proof" \
  "$failing_cargo" crates/codewire-graph-app/src/lib.rs
assert_graph_warning graph_cargo_fails 'synthetic cargo failure'
garbled_cargo="$TMP/garbled-cargo"
mkdir -p "$garbled_cargo"
printf '#!/usr/bin/env bash\necho "not metadata"\n' > "$garbled_cargo/cargo"
chmod +x "$garbled_cargo/cargo"
run_graph_case graph_cargo_garbled "policy $graph_workspace rust_pkg_codewire_graph_app static_guest_proof" \
  "$garbled_cargo" crates/codewire-graph-app/src/lib.rs
assert_graph_warning graph_cargo_garbled

# This repository's own graph, through the same real Cargo. The binary crate
# is a leaf; the platform-credentials test support reaches the crates that
# compile it.
live_paths="$TMP/live-graph.paths"
printf '%s\n' crates/codewire-cli-bin/src/main.rs > "$live_paths"
live_output="$(cd "$ROOT" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/1/head KIND_E2E_OPT_IN=false \
  "$SELECTOR" "$live_paths")"
assert_tokens live_graph_leaf 'policy rust rust_pkg_codewire_cli_bin' "$live_output"
printf '%s\n' crates/codewire-platform-credentials/tests/support/mod.rs > "$live_paths"
live_output="$(cd "$ROOT" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/1/head KIND_E2E_OPT_IN=false \
  "$SELECTOR" "$live_paths")"
for token in rust_pkg_codewire_orchestration rust_pkg_codewire_credential_broker \
    rust_pkg_codewire_credential_service; do
  if [[ "$(selection_value "$live_output")" != *"|${token}|"* ]]; then
    echo "live_graph_test_support: ${token} missing from $(selection_value "$live_output")" >&2
    exit 1
  fi
done
# The static guest's reproducibility proof (infra#1534) follows the guest's
# build inputs on this repository's own graph: a crate that builds into the
# guest, the workspace manifest, lockfile and toolchain, the proof itself and
# the protos the guest compiles. A change that selects only the guest's tests
# (its dev-dependency, local VM fixtures, other protos, kernel and Darwin
# scripts) runs its tests without the proof on a pull request. Every push to
# main that selects the guest runs it.
static_guest_case() {
  # static_guest_case EVENT run|omit PATH... (EVENT pull_request, ci-full or push)
  local event="$1" want="$2" ref=refs/pull/1/head output selection path
  local paths="$TMP/static-guest.$BASHPID.paths" event_path="$TMP/static-guest.$BASHPID.event"
  shift 2
  path="$*"
  [ "$event" != push ] || ref=refs/heads/main
  printf '%s\n' "$@" > "$paths"
  printf '{"pull_request":{"labels":[{"name":"%s"}]}}\n' "$event" > "$event_path"
  output="$(cd "$ROOT" && env -u GITHUB_OUTPUT GITHUB_EVENT_PATH="$event_path" \
    GITHUB_EVENT_NAME="${event/ci-full/pull_request}" GITHUB_REF="$ref" KIND_E2E_OPT_IN=false \
    "$SELECTOR" "$paths" 2>/dev/null)"
  selection="$(selection_value "$output")"
  [[ "$selection" == *'|transport_pkg_codewire_vmm_guest_probe|'* \
      && "$selection" == *'|static_guest_proof_omittable|'* ]] || {
    echo "static guest: a $event change to $path does not select the guest with an authoritative proof decision: $selection" >&2
    exit 1
  }
  if [ "$want" = run ] && [[ "$selection" != *'|static_guest_proof|'* ]]; then
    echo "static guest: a $event change to $path skips the reproducibility proof" >&2
    exit 1
  fi
  if [ "$want" = omit ] && [[ "$selection" == *'|static_guest_proof|'* ]]; then
    echo "static guest: a $event change to $path runs the reproducibility proof" >&2
    exit 1
  fi
}
for static_guest_path in \
    crates/codewire-vmm-guest-probe/src/main.rs \
    crates/codewire-vmm-guest-probe/Cargo.toml \
    crates/codewire-daemon/src/lib.rs \
    crates/codewire-daemon-proto/build.rs \
    crates/codewire-workload-secrets/src/lib.rs \
    libs/daemon-proto/proto/daemon/v1/daemon.proto \
    proto/codewire/bridge/v1/bridge.proto \
    scripts/ci/verify/build-local-vmm-initramfs.sh \
    Cargo.toml Cargo.lock rust-toolchain.toml; do
  static_guest_case pull_request run "$static_guest_path"
  static_guest_case push run "$static_guest_path"
done
for static_guest_path in \
    crates/codewire-workspace-hack/Cargo.toml \
    testdata/local-vm-network/README.md \
    proto/codewire/v1/common.proto \
    scripts/ci/verify/check-darwin-cross.sh; do
  static_guest_case pull_request omit "$static_guest_path"
  static_guest_case push run "$static_guest_path"
done
# An unclassified path selects all product verification, the guest's tests
# included, but it is never one of the guest's build inputs: alone it runs no
# proof, beside an input it does, and ci-full asks for what main runs.
static_guest_case pull_request omit unexplained/new-surface.txt
static_guest_case pull_request run unexplained/new-surface.txt Cargo.lock
static_guest_case pull_request run unexplained/new-surface.txt crates/codewire-daemon/src/lib.rs
static_guest_case ci-full run unexplained/new-surface.txt
static_guest_case ci-full run crates/codewire-workspace-hack/Cargo.toml
static_guest_case push run unexplained/new-surface.txt
# The proof never runs without the guest's own token, and its decision is
# authoritative only from a selector that knows it.
printf '%s\n' docs/dev/AGENT-WORKFLOW.md > "$TMP/static-guest-none.paths"
static_guest_none="$(selection_value "$(cd "$ROOT" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main KIND_E2E_OPT_IN=false \
  "$SELECTOR" "$TMP/static-guest-none.paths")")"
[[ "$static_guest_none" != *'|static_guest_proof'* ]] || {
  echo "static guest: a main push without the guest selects its proof: $static_guest_none" >&2
  exit 1
}
for selection_and_runs in \
    '|valid:v3|transport|transport_pkg_codewire_vmm_guest_probe|complete|=run' \
    '|valid:v3|static_guest_proof|static_guest_proof_omittable|transport|transport_pkg_codewire_vmm_guest_probe|complete|=run' \
    '|valid:v3|static_guest_proof_omittable|transport|transport_pkg_codewire_vmm_guest_probe|complete|=omit'; do
  if (SELECTION="${selection_and_runs%%=*}" bash -c '
      selected() { [[ "$SELECTION" == *"|$1|"* ]]; }
      eval "$1"
      static_guest_proof_runs' static-guest-runs \
      "$(awk '/^static_guest_proof_runs\(\) \{/,/^}/' "$ROOT/scripts/ci/verify/run-product-verification.sh")"); then
    static_guest_ran=run
  else
    static_guest_ran=omit
  fi
  [ "$static_guest_ran" = "${selection_and_runs#*=}" ] || {
    echo "static guest: the runner decides $static_guest_ran for ${selection_and_runs%%=*}" >&2
    exit 1
  }
done
grep -Fqx '    if shard_stage checks && static_guest_proof_runs; then' \
  <(awk '/^run_transport\(\) \{/,/^}/' "$ROOT/scripts/ci/verify/run-product-verification.sh") || {
  echo 'static guest: the local-vmm checks stage runs the proof without its decision' >&2
  exit 1
}
# --- End crate graph ----------------------------------------------------------

policy=policy
run_paths_case shared_provider_enrollment pull_request refs/pull/1/head false \
  'database policy rust rust_pkg_codewire_cli rust_pkg_codewire_credential_broker rust_pkg_codewire_credential_service' \
  crates/codewire-credential-broker/src/provider_enrollment.rs
run_paths_case platform_credential_store pull_request refs/pull/1/head false \
  'database policy rust rust_pkg_codewire_credential_broker rust_pkg_codewire_platform_credentials' \
  crates/codewire-platform-credentials/src/store.rs
run_paths_case platform_credential_store_database_tests pull_request refs/pull/1/head false \
  'database policy rust rust_pkg_codewire_credential_broker rust_pkg_codewire_platform_credentials' \
  crates/codewire-platform-credentials/tests/storage.rs
run_paths_case platform_credential_shared_model pull_request refs/pull/1/head false \
  'database policy rust rust_pkg_codewire_access rust_pkg_codewire_credential_broker rust_pkg_codewire_platform_credentials' \
  crates/codewire-access/src/model.rs
for broker_input in src/platform.rs src/platform/tests.rs src/runtime.rs src/lib.rs Cargo.toml; do
  run_paths_case platform_broker_authority pull_request refs/pull/1/head false \
    'database policy rust rust_pkg_codewire_credential_broker' \
    "crates/codewire-credential-broker/$broker_input"
done
run_paths_case local_broker_adapter pull_request refs/pull/1/head false \
  'policy rust rust_pkg_codewire_credential_broker' \
  crates/codewire-credential-broker/src/local.rs
run_paths_case docs pull_request refs/pull/1/head false "$policy" \
  docs/guide.md README.md AGENTS.md crates/README.md
run_paths_case safe_merge_helper pull_request refs/pull/1/head false \
  'ci_script_tests confidential_script_tests go_consumer_interop go_support policy release security security_js' scripts/dev/merge-pr.sh
run_paths_case selfhost_vm_helper pull_request refs/pull/1/head false \
  'policy ci_script_tests security security_js' \
  scripts/dev/selfhost-vm.sh scripts/ci/tests/test-selfhost-vm.sh
run_paths_case merge_message_template pull_request refs/pull/1/head false "$policy confidential_script_tests go_consumer_interop go_support release security security_js" \
  .gitea/default_merge_message/SQUASH_TEMPLATE.md
run_paths_case ios pull_request refs/pull/1/head false 'ios policy' \
  apps/ios/Sources/CodewireKit/Networking/CodewireClient.swift \
  apps/ios/Resources/Info.plist
run_paths_case ios_swift_bindings pull_request refs/pull/1/head false \
  'ios policy rust rust_pkg_codewire_client_ffi' \
  apps/ios/Sources/CodewireClientFFI/codewire_client_ffi.swift \
  apps/ios/FFI/include/module.modulemap
run_paths_case repository_ignores pull_request refs/pull/10/head false "$policy" \
  .gitignore .dockerignore
run_paths_case repository_attributes pull_request refs/pull/1010/head false "$policy" \
  .gitattributes
run_paths_case gitleaks_policy pull_request refs/pull/10101/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security' .gitleaks.toml
run_paths_case bun_review_baseline pull_request refs/pull/10102/head false \
  "$policy" .supplychain/bun-baseline.json
# The JavaScript supply-chain audit is grep-only, so every path it scans
# selects it beside that path's own families. #2517 changed a scanned script
# without selecting it, and the violation surfaced only on main.
run_paths_case js_audit_scanned_script pull_request refs/pull/2517/head false \
  'go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js' \
  scripts/ci/tests/test-support-images-workflow.sh
run_paths_case js_audit_scanned_workflow pull_request refs/pull/10103/head false \
  'deploy policy security security_js' .gitea/workflows/deploy-dev.yaml
run_paths_case js_audit_scanned_dockerfile pull_request refs/pull/10104/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js web' \
  apps/dashboard/Dockerfile
run_paths_case js_audit_scanned_root_package pull_request refs/pull/10105/head false \
  'contracts contracts_proto policy security security_js web' package.json
run_paths_case js_audit_scanned_package_json pull_request refs/pull/10106/head false \
  'contracts contracts_proto policy security security_js' \
  packages/codewire-proto-ts/tsconfig.json
run_paths_case js_audit_novnc_bundle_check pull_request refs/pull/10108/head false \
  'policy policy_shell security security_js' \
  scripts/checks/security/check-novnc-bundle.sh
run_paths_case js_audit_vendor_images_check pull_request refs/pull/10110/head false \
  'policy policy_shell security security_js' \
  scripts/checks/security/check-vendor-images.sh
run_paths_case js_audit_novnc_vendored_source pull_request refs/pull/10109/head false \
  'ci_plan_tests_omittable ci_script_tests_omittable deploy policy policy_shell_omittable repo_check_self_tests_omittable rust rust_pkg_codewire_dashboard_web security security_js web' \
  crates/codewire-dashboard-web/vendor/novnc-1.7.0/core/rfb.js
run_paths_case js_audit_unscanned_crate pull_request refs/pull/10107/head false \
  'policy rust rust_pkg_codewire_billing service_billing service_integration' \
  crates/codewire-billing/src/connect/billing.rs

# A wider audit must not outrun its selection: the selector's list covers a
# representative path for every pathspec the audit scans.
mapfile -t selector_js_audit_paths < <(
  sed -n '/^js_audit_paths=(/,/^)/s/^  "\(.*\)"$/\1/p' "$SELECTOR")
js_audit_selected() {
  local pattern
  for pattern in "${selector_js_audit_paths[@]}"; do
    # shellcheck disable=SC2053 # The unquoted side is the glob to match.
    [[ "$1" == $pattern ]] && return 0
  done
  return 1
}
if [ "${#selector_js_audit_paths[@]}" -eq 0 ] \
    || js_audit_selected crates/codewire-billing/src/lib.rs; then
  echo 'js_audit_paths: selector list is missing or matches an unscanned crate' >&2
  exit 1
fi
for audit_array in active_paths web_runtime_paths runtime_template_paths; do
  mapfile -t audit_pathspecs < <(
    sed -n "/^${audit_array}=(/,/^)/s/^  \"\\(.*\\)\"\$/\\1/p" \
      "$ROOT/scripts/checks/security/audit-js-supply-chain.sh")
  if [ "${#audit_pathspecs[@]}" -eq 0 ]; then
    echo "js_audit_paths: audit ${audit_array} not found" >&2
    exit 1
  fi
  for pathspec in "${audit_pathspecs[@]}"; do
    [[ "$pathspec" == ':('* ]] && continue
    example="${pathspec//\*\*/x/y}"
    example="${example//\*/x}"
    if ! js_audit_selected "$example"; then
      echo "js_audit_paths: selector does not cover audit pathspec ${pathspec}" >&2
      exit 1
    fi
  done
done
run_paths_case license_texts pull_request refs/pull/1011/head false "$policy" \
  LICENSE LICENSE-MIT LICENSE-APACHE LICENSE-BSD-3-CLAUSE \
  crates/codewire-cli/LICENSE packages/codewire-proto-ts/LICENSE-APACHE \
  proto/LICENSE-APACHE tests/contract/LICENSE
run_paths_case local_compose pull_request refs/pull/11/head false \
  'confidential_script_tests database deploy go_consumer_interop go_support policy release web' docker-compose.yml
run_paths_case local_compose_kind_opt_in pull_request refs/pull/111/head true \
  'confidential_script_tests database deploy edge_kind go_consumer_interop go_support kind policy release web' docker-compose.yml
run_paths_case ci_self pull_request refs/pull/2/head false \
  'confidential_script_tests deploy dev_smoke_script_tests go_consumer_interop go_support policy policy_shell release rust_curated_locks security security_js' \
  .gitea/workflows/ci.yaml .gitea/workflows/manual-diagnostics.yaml \
  .gitea/workflows/source-approval.yml \
  scripts/ci/select/select-verification.sh \
  scripts/ci/select/emit-verification-matrices.sh \
  scripts/ci/select/require-verification-results.sh \
  scripts/ci/receipts/emit-verification-receipt.py \
  scripts/ci/receipts/verify-tested-tree-receipt.sh \
  scripts/ci/receipts/verify-release-tag-receipt.sh \
  scripts/ci/tests/test-require-verification-results.sh \
  scripts/ci/tests/test-emit-verification-matrices.sh \
  scripts/ci/tests/test-verify-tested-tree-receipt.sh \
  scripts/ci/tests/test-verify-release-tag-receipt.sh \
  scripts/ci/tests/test-source-approval-workflow.sh
# The host Rust build fixture selects Policy alone; an unmapped workflow is
# unclassified and qualifies in full.
run_paths_case host_rust_build_fixture pull_request refs/pull/3055/head false \
  'policy security security_js' \
  scripts/ci/tests/test-run-host-rust-build.sh
# So does the check that every script test is run by something.
run_paths_case ci_tests_wired pull_request refs/pull/3055/head false \
  'policy security security_js' \
  scripts/ci/tests/test-ci-tests-wired.sh
printf '%s\n' .gitea/workflows/unmapped-neighbour.yaml > "$TMP/unmapped-workflow.paths"
unmapped_workflow="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/3055/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$TMP/unmapped-workflow.paths" 2>/dev/null)"
assert_contract_field unmapped_workflow "$unmapped_workflow" classification unclassified
assert_contract_field unmapped_workflow "$unmapped_workflow" required_local_mode full
# Integration plugins (Orca, herdr, Harbor, Inspect AI, langchain-codewire,
# Cased, VibeKit, Rivet, OpenHands) select only Policy, whose CI-script tests
# run their stub/mocked tests; they never select every family.
run_paths_case integration_plugins pull_request refs/pull/4207/head false \
  'policy' \
  integrations/orca/src/common.sh integrations/orca/recipes/local.json \
  integrations/herdr/bin/codewire.sh integrations/herdr/herdr-plugin.toml \
  integrations/harbor/codewire_harbor/environment.py \
  integrations/inspect/inspect_codewire/sandbox.py \
  integrations/langchain-codewire/langchain_codewire/sandbox.py \
  integrations/langchain-codewire/pyproject.toml \
  integrations/cased/codewire_cased/provider.py \
  integrations/vibekit/src/provider.js integrations/vibekit/package.json \
  integrations/rivet/src/provider.js integrations/rivet/package.json \
  integrations/openhands/codewire_openhands/runtime.py
run_paths_case integration_plugins_test pull_request refs/pull/4207/head false \
  'policy security security_js' \
  scripts/ci/tests/test-integration-plugins.sh
# Deleting the retired local merge gate (#3119 step 2.3) is classified, so its
# removal does not select every family.
run_paths_case retired_local_gate pull_request refs/pull/3119/head false \
  'policy security security_js' \
  .gitea/workflows/merge-check.yaml scripts/ci/plan/verified-base.py \
  scripts/ci/receipts/ci-merge-check.py scripts/ci/receipts/local-prepush-receipt.py \
  scripts/ci/select/merge-gate.py scripts/ci/select/merge-gate.tsv \
  scripts/ci/tests/test-ci-merge-check.py scripts/ci/tests/test-local-prepush-receipt.sh \
  scripts/ci/tests/test-merge-gate.py
# The integration PostgreSQL helper and its test are not tooling alone: the
# harness guard below proves they select database and every service (#3198).
run_paths_case ci_rewrite pull_request refs/pull/20/head false \
  'confidential_script_tests dev_smoke_script_tests go_consumer_interop go_support policy release rust_curated_locks security security_js' \
  .githooks/pre-push scripts/dev/preflight.sh \
  scripts/ci/verify/resolve-cargo-target-dir.sh \
  scripts/ci/verify/run-product-verification.sh \
  scripts/ci/tests/test-retired-local-sdk-contract.sh \
  scripts/checks/security/audit-rust-only-runtime.sh \
  scripts/ci/verify/rust-stack-rehearsal.sh \
  scripts/ci/tests/test-go-source-ownership.sh \
  scripts/ci/tests/test-resolve-cargo-target-dir.sh \
  scripts/ci/tests/test-cargo-target-runner-failures.sh \
  scripts/ci/tests/test-agent-sandbox-pin.sh \
  scripts/ci/tests/test-rust-owned-fixtures.sh \
  scripts/ci/tests/test-cargo-cache-capacity.sh \
  scripts/ci/tests/fixtures/cargo-cache-df.sh \
  scripts/ci/tests/test-select-verification.sh
# The shared runs-on fixtures feed only CI-script tests.
run_paths_case ci_runner_fixtures pull_request refs/pull/3189/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js' \
  scripts/ci/tests/fixtures/ci-runners.sh scripts/ci/tests/ci_runner_fixtures.py
run_paths_case retired_cache_surface pull_request refs/pull/200/head false \
  "$policy security security_js" \
  .gitea/workflows/rust-cache-refresh.yaml \
  scripts/ci/cache/prepare-rust-dependency-cache.sh \
  scripts/ci/cache/select-rust-cache-key.sh \
  scripts/ci/receipts/emit-rust-cache-receipt.py \
  scripts/ci/receipts/verify-rust-cache-receipt.sh \
  scripts/ci/tests/test-rust-cache-workflow.sh \
  scripts/ci/tests/test-rust-cache-receipts.sh
run_paths_case shellcheck_policy_domain_future pull_request refs/pull/2001/head false \
  'policy policy_shell security security_js' scripts/ci/tests/test-shellcheck-policy-domain.sh
run_paths_case openbao_secret_authority_policy pull_request refs/pull/20011/head false \
  'policy policy_shell security security_js' scripts/ci/tests/test-openbao-only-secret-authority.sh \
  scripts/ci/tests/test-preflight-openbao-native-secrets.sh \
  scripts/ci/tests/test-sync-local-secrets.sh
run_paths_case local_secret_sync_policy pull_request refs/pull/20012/head false \
  'policy policy_shell security security_js' scripts/dev/kind/sync-local-secrets.sh
# test-buildx-builder.sh reads workstation-cpu.sh's builder_owner from the
# tree, so the families that run that test run too.
run_paths_case workstation_cpu_helper pull_request refs/pull/20016/head false \
  'confidential_script_tests deploy go_consumer_interop go_support policy policy_shell release security security_js' \
  scripts/dev/workstation-cpu.sh docs/dev/AGENT-WORKFLOW.md
run_paths_case orchestrator_helpers pull_request refs/pull/20017/head false \
  'policy policy_shell security security_js' scripts/dev/orchestrator/merge-queue.sh \
  scripts/ci/tests/test-orchestrator-scripts.sh scripts/dev/orchestrator/github-repository-protection.py \
  scripts/ci/tests/test-github-repository-protection.py
run_paths_case kind_runtime_images_fixture pull_request refs/pull/20014/head false \
  'policy policy_shell security security_js' scripts/ci/tests/test-kind-runtime-images.sh
run_paths_case kind_device_ownership_fixture pull_request refs/pull/20018/head false \
  'policy policy_shell security security_js' scripts/ci/tests/test-kind-device-ownership.sh
run_paths_case kind_watch_github_app_fixture pull_request refs/pull/20015/head false \
  'policy policy_shell security security_js' scripts/ci/tests/test-kind-watch-github-app.sh
# The retained-cluster helpers are policy even where Kind would run; any other
# scripts/dev/kind helper still selects the Kind gate.
run_paths_case kind_retained_helpers_main push refs/heads/main false \
  'policy policy_shell security security_js' scripts/dev/kind/dev-loop.sh scripts/ci/tests/test-kind-runtime-images.sh \
  scripts/ci/tests/test-kind-watch-github-app.sh scripts/ci/tests/test-kind-device-ownership.sh
run_paths_case kind_deploy_helper_main push refs/heads/main false \
  'policy policy_shell security security_js' scripts/dev/kind/deploy-service.sh scripts/dev/kind/trust-roots.sh \
  deployments/docker/kind-dev-binary.Dockerfile
run_paths_case kind_dev_helper_main push refs/heads/main false \
  "edge_kind ${MAIN_PUSH_KIND} policy policy_shell security security_js" scripts/dev/kind/kind-forwards.sh
# The retained cluster's database helper runs its hermetic fixture, not Kind.
run_paths_case kind_database_helper_main push refs/heads/main false \
  'edge_kind policy policy_shell security security_js' scripts/dev/kind/database.sh
run_paths_case root_secret_authority_inputs pull_request refs/pull/20013/head false \
  'policy' .env.example secret-authority.example.json
run_paths_case ci_tool_download_contract pull_request refs/pull/2002/head false \
  'deploy policy policy_shell security security_js' scripts/ci/tests/test-ci-tool-downloads.sh
# The local Kind dev-binary Dockerfile is not a product image input.
run_paths_case kind_dev_binary_dockerfile pull_request refs/pull/2091/head false \
  'policy' deployments/docker/kind-dev-binary.Dockerfile
run_paths_case kind_dev_binary_with_product_dockerfile pull_request refs/pull/2092/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests' \
  deployments/docker/kind-dev-binary.Dockerfile docker-bake.hcl
run_paths_case product_image_build_graph pull_request refs/pull/2003/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  docker-bake.hcl scripts/ci/images/build-kind-images.sh \
  scripts/ci/images/run-rust-build.sh
run_paths_case product_image_build_graph_kind pull_request refs/pull/2004/head true \
  'deploy edge_kind go_consumer_interop go_support kind policy release confidential_script_tests security security_js' \
  docker-bake.hcl scripts/ci/images/build-kind-images.sh \
  scripts/ci/images/run-rust-build.sh
# The owned BuildKit builder removal is shared by the workspace verification
# and the Kind image build, so it selects both consumers' families.
run_paths_case buildx_builder_removal pull_request refs/pull/3072/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/images/buildx-builder.sh scripts/ci/tests/test-buildx-builder.sh
run_paths_case buildx_builder_owner_record pull_request refs/pull/3072/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/dev/builder-owner.sh
run_paths_case buildx_builder_removal_kind pull_request refs/pull/3073/head true \
  'deploy edge_kind go_consumer_interop go_support kind policy release confidential_script_tests security security_js' \
  scripts/ci/images/buildx-builder.sh scripts/ci/tests/test-buildx-builder.sh
run_paths_case harbor_runtime_pull_contract pull_request refs/pull/2006/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/tests/test-harbor-runtime-pull-contract.sh
run_paths_case protected_runtime_signing pull_request refs/pull/2005/head false \
  'deploy go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js' \
  scripts/ci/images/cosign-private-signing-config.json \
  scripts/ci/images/sign-runtime-image-set.sh \
  scripts/ci/tests/test-sign-runtime-image-set.sh \
  scripts/ci/images/egress-image-tag.sh \
  scripts/ci/images/component-fingerprint.py \
  scripts/ci/images/check-fp-reuse.sh \
  scripts/ci/images/verify-fp-reuse.py \
  scripts/ci/images/publish-release-manifest.py \
  scripts/ci/tests/test-egress-image-tag.sh \
  scripts/ci/tests/test-verify-fp-reuse.py \
  scripts/ci/tests/test-publish-release-manifest.py \
  scripts/ci/trust/codewire-runtime-signing.pub
# The protected Dev runtime builder and its contract never build a Kind image:
# they select Deploy and release verification, not Kind, even on main.
run_paths_case protected_runtime_builder push refs/heads/main false \
  'deploy go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js' \
  scripts/ci/images/build-push-runtime-images.sh \
  scripts/ci/tests/test-build-push-runtime-images.sh
# Dev delivery from main CI's verdict (#2892): the descent check runs in
# Deploy, as does the superseded-delivery cancellation with its contract, and
# the trigger CI's final job runs, with its contract, in Deploy and Policy.
run_paths_case dev_delivery_descent_check push refs/heads/main false \
  'deploy policy policy_shell security security_js' \
  scripts/ci/deploy/require-dev-descent.sh
run_paths_case dev_delivery_cancel_superseded push refs/heads/main false \
  'deploy policy security security_js' \
  scripts/ci/deploy/wait-for-dev-delivery-turn.py \
  scripts/ci/tests/test-wait-for-dev-delivery-turn.py
run_paths_case dev_delivery_trigger push refs/heads/main false \
  'deploy policy security security_js' \
  scripts/ci/deploy/rerun-dev-publish.py \
  scripts/ci/tests/test-rerun-dev-publish.py \
  scripts/ci/deploy/rerun-egress-pin-propose.py \
  scripts/ci/deploy/rerun-metal-worker-pin-propose.py \
  scripts/ci/deploy/rerun-pod-runtime-pin-propose.py \
  scripts/ci/tests/test-rerun-egress-pin-propose.py
run_paths_case dev_delivery_failure_recovery pull_request refs/pull/6173/head false \
  'deploy policy security security_js' \
  scripts/ci/deploy/dev-delivery-failure.py \
  scripts/ci/tests/test-dev-delivery-failure.py
# The Codewire chart, its equivalence with the Kustomize trees and that
# check's fixture run in Deploy (#2908).
run_paths_case helm_chart_equivalence pull_request refs/pull/2908/head false \
  'deploy policy security security_js' \
  deployments/helm/codewire/values.yaml \
  scripts/ci/tests/test-deploy-helm-chart.py \
  scripts/ci/tests/fixtures/helm-chart-values-source.yaml
# The services' container hardening check runs in Deploy too (#5505).
run_paths_case service_container_hardening pull_request refs/pull/5505/head false \
  'deploy policy security security_js' \
  scripts/ci/tests/test-deploy-service-hardening.py
# The parsed structure of ci.yaml is a Policy CI-script test.
run_paths_case ci_workflow_structure pull_request refs/pull/3660/head false \
  'policy security security_js' scripts/ci/tests/test-ci-workflow-structure.py
run_paths_case pull_request_fail_fast pull_request refs/pull/3400/head false \
  'deploy policy security security_js' \
  scripts/ci/select/fail-fast-watch.py \
  scripts/ci/tests/test-fail-fast-watch.py
run_paths_case pull_request_admission pull_request refs/pull/4510/head false \
  'deploy policy security security_js' \
  scripts/ci/select/pr-admission.py \
  scripts/ci/tests/test-pr-admission.py
run_paths_case production_signature_reuse pull_request refs/pull/2007/head false \
  'deploy go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js' \
  scripts/ci/images/verify-runtime-image-signatures.sh \
  scripts/ci/tests/test-verify-runtime-image-signatures.sh
run_paths_case protected_support_signing pull_request refs/pull/5425/head false \
  'deploy go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js' \
  scripts/ci/images/sign-support-image-set.sh \
  scripts/ci/tests/test-sign-support-image-set.sh \
  scripts/ci/images/verify-support-image-signatures.sh \
  scripts/ci/tests/test-verify-support-image-signatures.sh \
  scripts/ci/tests/test-workspace-image-pin-verify.sh \
  scripts/ci/trust/codewire-support-signing.pub
run_paths_case runtime_plan_ci pull_request refs/pull/201/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/deploy/resolve-deployed-source.sh \
  scripts/ci/plan/apply-deploy-plan.py \
  scripts/ci/images/resolve-published-support-pair.sh \
  scripts/ci/tests/test-resolve-published-support-pair.sh \
  scripts/ci/tests/test-resolve-deployed-source.sh
run_paths_case repo_checks pull_request refs/pull/21/head false \
  'contracts contracts_proto deploy go_consumer_interop go_support policy release confidential_script_tests security security_idp_kek security_js' \
  scripts/checks/repo_checks.py
run_paths_case repo_policy_modules pull_request refs/pull/22/head false \
  'contracts contracts_proto deploy go_consumer_interop go_support policy release confidential_script_tests security security_idp_kek security_js' \
  scripts/checks/repo_policy/mesh.py
run_paths_case repo_license_inventory pull_request refs/pull/2201/head false \
  'policy security security_js' scripts/checks/repo_policy/licensing.py
run_paths_case repo_public_address_guard pull_request refs/pull/2203/head false \
  'policy security security_js' scripts/checks/repo_policy/public_addresses.py
run_paths_case repo_private_host_guard pull_request refs/pull/3189/head false \
  'policy security security_js' scripts/checks/repo_policy/private_hosts.py
run_present_paths_case repo_live_state_guard pull_request refs/pull/4762/head false \
  'policy security security_js' scripts/checks/repo_policy/live_state.py
run_present_paths_case live_state_allowlist pull_request refs/pull/4763/head false \
  'policy security security_js' scripts/checks/contracts/live-state-allowlist.json
run_present_paths_case os_splits_ledger pull_request refs/pull/5830/head false \
  'policy security security_js' scripts/checks/repo_policy/os-splits.toml
run_paths_case repo_license_with_other_policy pull_request refs/pull/2202/head false \
  'contracts contracts_proto deploy go_consumer_interop go_support policy release confidential_script_tests security security_idp_kek security_js' \
  scripts/checks/repo_policy/licensing.py scripts/checks/repo_policy/mesh.py
run_paths_case service_ssh_image_verifier pull_request refs/pull/1922/head false \
  'policy security security_js' scripts/ci/tests/test-service-ssh-image-verifier.sh \
  scripts/ci/verify/service-ssh-image-contract.sh scripts/ci/verify/verify-service-ssh-image.sh
# The public install/update/rollback acceptance journey is release tooling.
run_paths_case release_update_journey pull_request refs/pull/3/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/dev/test-cw-release-update.py
run_paths_case apt_transactions pull_request refs/pull/3/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/tests/test-apt-get-with-retry.sh

run_paths_case release pull_request refs/pull/3/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  .gitea/workflows/cli-release.yaml \
  .gitea/workflows/mirror-github.yaml \
  keys/production-release.asc \
  apps/cli/README.md \
  images/base/Dockerfile \
  images/base/entrypoint.sh \
  scripts/ci/release/mirror-canonical-release-tag.sh \
  scripts/ci/release/mirror-git-tags.sh \
  scripts/ci/tests/test-base-image-source.sh \
  scripts/ci/images/copy-image-to-ghcr.sh \
  scripts/ci/images/publish-image-to-ghcr.sh \
  scripts/ci/images/resolve-published-support-pair.sh \
  scripts/ci/images/run-skopeo-container.sh \
  scripts/ci/release/package-cw-release.sh \
  scripts/ci/release/publish-cw-release.sh \
  scripts/ci/tests/test-copy-image-to-ghcr.sh \
  scripts/ci/tests/test-publish-image-to-ghcr.sh \
  scripts/ci/tests/test-resolve-published-support-pair.sh \
  scripts/ci/tests/test-run-skopeo-container.sh \
  scripts/ci/tests/test-support-images-workflow.sh \
  scripts/ci/tests/test-workspace-image-verify-workflow.sh \
  scripts/ci/tests/test-build-push-image.sh \
  scripts/ci/tests/test-mirror-git-tags.sh \
  scripts/ci/tests/test-publish-cw-release.sh \
  scripts/ci/tests/test-verify-cw-release-signing-key.sh \
  scripts/ci/tests/test-verify-release-tag-ref.sh \
  scripts/ci/release/verify-cw-release-signing-key.sh \
  scripts/ci/release/verify-release-tag-ref.sh \
  scripts/ci/release/confirm-release-checkout.sh \
  scripts/ci/release/require-production-accepted.sh \
  scripts/ci/tests/test-require-production-accepted.sh \
  scripts/ci/release/wait-for-production-accepted.sh \
  scripts/ci/tests/test-wait-for-production-accepted.sh \
  scripts/ci/release/alias-release-images.sh \
  scripts/ci/release/finish-prod-release.sh \
  scripts/ci/release/find-pending-release.sh \
  scripts/ci/tests/test-find-pending-release.sh \
  scripts/ci/release/release-turn.py \
  scripts/ci/tests/test-release-turn.py \
  scripts/ci/release/release-tags.sh \
  scripts/ci/release/require-current-release.sh \
  scripts/ci/release/confirm-release-checkout.sh \
  install.sh
# The release key and the install script are compiled into codewire-cli,
# codewire-cw-release and the dashboard with include_str!, so they also select
# those crates (and, with a real crate graph, their dependents; infra#1534).
run_paths_case release_embedded_inputs pull_request refs/pull/3/head false \
  'ci_script_tests confidential_script_tests go_consumer_interop go_support policy policy_shell release rust rust_pkg_codewire_cli rust_pkg_codewire_cw_release rust_pkg_codewire_dashboard_web security security_js' \
  apps/cli/GPG_PUBLIC_KEY.asc \
  apps/cli/install.sh
# Presence matters: an unlisted existing script selects unknown/full, while
# deleted scripts deliberately remain policy-only. Prove each new owner path.
run_present_paths_case bounded_external_downloads \
  pull_request refs/pull/2691/head false \
  'go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js' \
  scripts/ci/release/fetch-pinned.sh \
  scripts/ci/tests/test-fetch-pinned.sh
run_present_paths_case bounded_artifact_downloads \
  pull_request refs/pull/8708/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/release/download_workflow_artifact.py \
  scripts/ci/tests/test-download-workflow-artifact.py
run_present_paths_case public_installer_test \
  pull_request refs/pull/952/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/tests/test-cw-install.py
run_present_paths_case windows_packaging_test \
  pull_request refs/pull/6797/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/release/cw_windows_package.py \
  scripts/ci/tests/test-cw-windows-packaging.py
run_present_paths_case windows_release_builder_test \
  pull_request refs/pull/6797/head false \
  'go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js' \
  scripts/ci/release/build-cw-windows.sh \
  scripts/ci/release/cw-release-windows-build.sh \
  scripts/ci/release/cw-release-windows.Dockerfile \
  scripts/ci/release/cw-release-windows.Dockerfile.dockerignore \
  scripts/ci/release/cw-release-windows.hcl \
  scripts/ci/release/package-cw-windows.sh \
  scripts/ci/tests/test-build-cw-windows.sh
# The support-image superseded-commit rule is part of support-images.yaml.
run_present_paths_case support_superseded_rule \
  pull_request refs/pull/3013/head false \
  'go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js' \
  scripts/ci/images/support-superseded.sh
# The support-pair alias publisher is part of support-images.yaml too.
run_present_paths_case support_pair_alias \
  pull_request refs/pull/3013/head false \
  'go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js' \
  scripts/ci/images/alias-support-pair.sh \
  scripts/ci/tests/test-alias-support-pair.sh
run_paths_case protected_delivery_credentials pull_request refs/pull/31/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/setup/curl-transport-retry.sh \
  scripts/ci/setup/fetch-forgejo-deploy-prod-token.sh \
  scripts/ci/setup/fetch-openbao-github-mirror-credentials.sh \
  scripts/ci/setup/release-run-identity.sh \
  scripts/ci/release/mint-github-app-token.sh \
  scripts/ci/release/mirror-github.sh \
  scripts/ci/tests/test-fetch-openbao-github-mirror-credentials.sh \
  scripts/ci/tests/test-mint-github-app-token.sh
run_paths_case sccache_r2_consumer pull_request refs/pull/1749/head false \
  'policy security security_js' \
  scripts/ci/setup/fetch-openbao-sccache-r2-credentials.sh
run_paths_case sccache_r2_consumer_fixture pull_request refs/pull/1750/head false \
  'policy security security_js' \
  scripts/ci/tests/test-fetch-openbao-sccache-r2-credentials.sh
run_paths_case sccache_r2_protected_consumer pull_request refs/pull/2354/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/setup/fetch-openbao-sccache-r2-protected-credentials.sh
run_paths_case sccache_r2_protected_consumer_fixture pull_request refs/pull/2355/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/tests/test-fetch-openbao-sccache-r2-protected-credentials.sh
run_paths_case sccache_r2_protected_selector pull_request refs/pull/2356/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/setup/select-protected-rust-cache.sh
run_paths_case sccache_r2_protected_selector_fixture pull_request refs/pull/2357/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/tests/test-select-protected-rust-cache.sh
run_paths_case sccache_host_selector pull_request refs/pull/1751/head false \
  'policy rust rust_workspace security security_js' \
  scripts/ci/setup/select-untrusted-rust-cache.sh \
  scripts/ci/setup/finish-untrusted-rust-cache.sh
run_paths_case sccache_host_selector_fixture pull_request refs/pull/1752/head false \
  'policy security security_js' \
  scripts/ci/tests/test-select-untrusted-rust-cache.sh
run_paths_case warm_rust_cache pull_request refs/pull/3094/head false \
  'policy rust rust_workspace security security_js' \
  scripts/ci/setup/select-warm-rust-cache.sh \
  scripts/ci/setup/finish-warm-rust-cache.sh
run_paths_case warm_rust_cache_fixture pull_request refs/pull/3095/head false \
  'policy security security_js' \
  scripts/ci/tests/test-warm-rust-cache.sh
run_paths_case bound_cargo_jobs pull_request refs/pull/3101/head false \
  'policy rust rust_workspace security security_js' \
  scripts/ci/setup/bound-cargo-jobs.sh
run_paths_case bound_cargo_jobs_fixture pull_request refs/pull/3102/head false \
  'policy security security_js' \
  scripts/ci/tests/test-bound-cargo-jobs.sh
# The build runner's own fixtures select Policy, which runs them, not the
# Rust families their scripts build for (#3494).
run_paths_case build_once_fixtures pull_request refs/pull/3494/head false \
  'policy security security_js' \
  scripts/ci/tests/test-build-once.sh scripts/ci/tests/test-heavy-unit-rustc.sh \
  scripts/ci/tests/test-run-rust-checks.sh \
  scripts/ci/tests/test-check-orchestration-stack-frames.py
# A test job's merged source and its fixture select Policy, which runs them (#5146).
run_paths_case merged_source_placement pull_request refs/pull/5228/head false \
  'policy security security_js' \
  scripts/ci/setup/place-build-source.sh scripts/ci/tests/test-place-build-source.sh
# Compile once's build half selects the Rust families it builds for, and the
# guest CPU share also the database and service families whose lanes and
# test threads it sizes (infra#1632).
run_paths_case build_once_builder pull_request refs/pull/3356/head false \
  'policy rust rust_workspace security security_js' \
  scripts/ci/setup/build-once.sh
# The build runner's jobserver and the Rust checks job's script select the
# Rust families they build and check (infra#1632).
run_paths_case rust_checks_script pull_request refs/pull/3451/head false \
  'policy rust rust_workspace security security_js' \
  scripts/ci/verify/run-rust-checks.sh
run_paths_case orchestration_stack_gate_script pull_request refs/pull/8966/head false \
  'policy rust rust_pkg_codewire_orchestration security security_js' \
  scripts/ci/verify/check-orchestration-stack-frames.py
run_paths_case build_once_jobserver pull_request refs/pull/3452/head false \
  'confidential_script_tests deploy go_consumer_interop go_support policy release rust rust_workspace security security_js' \
  scripts/ci/setup/jobserver.py
run_paths_case build_once_peak_rss pull_request refs/pull/6556/head false \
  'policy rust rust_workspace security security_js' \
  scripts/ci/setup/peak-rss.py
run_paths_case build_once_heavy_unit pull_request refs/pull/6556/head false \
  'policy rust rust_workspace security security_js' \
  scripts/ci/setup/heavy-unit-rustc.sh
run_paths_case guest_cpu_share pull_request refs/pull/3413/head false \
  'database policy rust rust_workspace security security_js service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
  scripts/ci/setup/cpu-share.sh
run_paths_case workspace_cache_consumers pull_request refs/pull/2047/head false \
  'confidential_script_tests deploy go_consumer_interop go_support policy release security security_js' \
  scripts/ci/setup/select-untrusted-workspace-cache.sh \
  scripts/ci/setup/prepare-workspace-cache-measurement.sh \
  scripts/ci/setup/select-workspace-cache-experiment.py \
  scripts/ci/images/workspace-cache.sh \
  scripts/ci/tests/test-select-untrusted-workspace-cache.sh \
  scripts/ci/tests/test-workspace-cache.sh \
  scripts/ci/tests/test-workspace-cache-experiment.py \
  scripts/ci/verify/workspace-cache-report.py \
  scripts/ci/tests/probe-workspace-r2-cache.sh \
  scripts/ci/tests/test-workspace-cache-probes.py \
  scripts/ci/verify/workspace-cache-probes.py \
  scripts/ci/tests/canary-workspace-r2-cache.sh
run_paths_case cw_image_source_consumers pull_request refs/pull/2255/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js' \
  scripts/ci/images/prepare-cw-source-context.py \
  scripts/ci/images/build-cw-runtime-source.py \
  scripts/ci/images/finalize-cw-runtime-source.py \
  scripts/ci/images/prepare-cw-image-context.py \
  scripts/ci/images/cw-image-consumer.py \
  scripts/ci/images/cw-image-consumer.sh \
  scripts/ci/images/cw-image-source.py \
  scripts/ci/images/build-product-images.sh \
  scripts/ci/tests/test-cw-image-context.py \
  scripts/ci/tests/test-cw-runtime-source.py \
  scripts/ci/tests/test-cw-image-consumer.py \
  scripts/ci/tests/test-cw-image-source.py \
  scripts/ci/tests/cw_image_fixtures.py
run_present_paths_case workspace_cache_experiment_consumers pull_request refs/pull/2047/head false \
  'policy policy_shell security security_js' \
  scripts/ci/setup/select-workspace-cache-experiment.py \
  scripts/ci/tests/probe-workspace-r2-cache.sh \
  scripts/ci/tests/test-workspace-cache-experiment.py \
  scripts/ci/tests/test-workspace-cache-probes.py \
  scripts/ci/verify/workspace-cache-probes.py \
  scripts/ci/verify/workspace-cache-report.py
run_paths_case dev_deploy_contract pull_request refs/pull/30/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' scripts/ci/tests/test-deploy-dev.sh
run_paths_case dev_smoke_receipt pull_request refs/pull/302/head false \
  'policy security security_js' \
  .gitea/workflows/dev-deployment-smoke-receipt.yaml \
  scripts/ci/tests/test-dev-deployment-smoke-receipt.sh
run_paths_case ci_start_latency pull_request refs/pull/3030/head false \
  'policy security security_js' \
  .gitea/workflows/ci-start-latency.yaml \
  scripts/ci/measure/README.md \
  scripts/ci/measure/forgejo-ci-start-latency \
  scripts/ci/measure/forgejo-ci-start-latency.sha256
run_paths_case local_job_runner pull_request refs/pull/3542/head false \
  'policy security security_js' \
  scripts/ci/local/run-family.sh \
  scripts/ci/local/run-job-steps.sh \
  scripts/ci/local/ci-job-plan.py \
  scripts/ci/tests/test-ci-job-plan.py
run_paths_case ci_done_measures pull_request refs/pull/3144/head false \
  'policy security security_js' \
  .gitea/workflows/ci-done-measures.yaml \
  scripts/ci/measure/ci-done-measures \
  scripts/ci/tests/test-ci-done-measures.py
run_paths_case test_coverage_tooling pull_request refs/pull/6931/head false \
  'policy security security_js' \
  .gitea/workflows/coverage.yaml \
  .config/coverage-ratchet.json \
  scripts/dev/coverage.py \
  scripts/dev/coverage-rustc-wrapper.sh \
  scripts/dev/coverage_diff_gate.py \
  scripts/dev/coverage-sdk-ts.mjs \
  scripts/dev/coverage_sdk_python.py \
  scripts/ci/tests/test-coverage.py
run_paths_case credential_canary_scanner pull_request refs/pull/3999/head false \
  'policy security security_js' \
  scripts/ci/verify/scan-credential-canaries.py \
  scripts/ci/tests/test-scan-credential-canaries.py
run_paths_case token_shape_scanner pull_request refs/pull/6194/head false \
  'policy security security_js' \
  scripts/ci/verify/scan-token-shapes.py \
  scripts/ci/tests/test-scan-token-shapes.py
run_paths_case github_app_permissions pull_request refs/pull/4926/head false \
  'policy security security_js' \
  .gitea/workflows/github-app-permissions.yaml \
  scripts/ci/verify/check-github-app-permissions.py \
  scripts/ci/tests/test-check-github-app-permissions.py
run_paths_case readme_recording_renderer pull_request refs/pull/4942/head false \
  'policy security security_js' \
  scripts/docs/render-terminal-svg.py \
  scripts/ci/tests/test-render-terminal-svg.py
run_paths_case retired_prod_readonly_smoke pull_request refs/pull/3021/head false \
  'policy security security_js' \
  .gitea/workflows/prod-readonly-smoke.yaml \
  scripts/ci/setup/setup-kubeconfig.sh \
  scripts/ci/tests/test-setup-kubeconfig.sh
run_paths_case retired_promotion_control pull_request refs/pull/300/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/deprecated-promotion-control.sh \
  scripts/ci/test-deprecated-promotion-control.py
run_paths_case sha_dispatch pull_request refs/pull/301/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/deploy/dispatch-deploy-dev.sh \
  scripts/ci/tests/test-dispatch-deploy-dev.sh \
  scripts/ci/deploy/dispatch-deploy-prod.sh \
  scripts/ci/tests/test-dispatch-deploy-prod.sh
run_paths_case dev_deploy_oidc pull_request refs/pull/3011/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/setup/fetch-forgejo-deploy-dev-token.sh \
  scripts/ci/tests/test-fetch-forgejo-deploy-dev-token.sh
run_paths_case idp_kek_boundary pull_request refs/pull/32/head false \
  'deploy policy security security_idp_kek security_js' \
  deployments/k8s/idp/deployment.yaml
run_paths_case orchestration_host_key_authz pull_request refs/pull/910/head false \
  'deploy policy security security_idp_kek security_js' deployments/k8s/orchestration/internal-roots-authz.yaml
run_paths_case leaf_rust pull_request refs/pull/4/head false \
  'policy rust rust_pkg_codewire_cli' \
  crates/codewire-cli/src/commands/info.rs
run_paths_case cli_bin_rust pull_request refs/pull/400/head false \
  'policy rust rust_pkg_codewire_cli_bin' \
  crates/codewire-cli-bin/Cargo.toml
run_paths_case repository_codewire_yaml pull_request refs/pull/404/head false \
  'policy rust rust_pkg_codewire_project' \
  codewire.yaml
run_paths_case detached_desktop pull_request refs/pull/401/head false \
  'policy rust rust_pkg_codewire_desktop' \
  crates/codewire-desktop/src/main.rs
run_paths_case desktop_shared_types pull_request refs/pull/4011/head false \
  'policy rust rust_pkg_codewire_desktop rust_pkg_codewire_types' \
  crates/codewire-types/src/types.rs
run_paths_case retired_platform_native pull_request refs/pull/402/head false \
  'policy rust rust_pkg_codewire_desktop' \
  crates/codewire-platform-native/src/lib.rs
run_paths_case detached_ui pull_request refs/pull/403/head false \
  'policy rust rust_pkg_codewire_desktop' \
  crates/codewire-ui/src/lib.rs
run_paths_case native_desktop_ui_guard pull_request refs/pull/4031/head false \
  'policy rust rust_pkg_codewire_desktop security security_js' \
  scripts/checks/source/check-native-desktop-ui.py \
  scripts/checks/contracts/native-desktop-ui-policy.json
run_paths_case detached_desktop_package pull_request refs/pull/404/head false \
  'policy rust rust_pkg_codewire_desktop security security_js' \
  scripts/ci/release/package-codewire-desktop.sh \
  scripts/ci/tests/test-package-codewire-desktop.sh
run_paths_case retired_desktop_workflow pull_request refs/pull/405/head false \
  'policy security security_js' .gitea/workflows/desktop-package.yaml
run_paths_case artifact_plan_policy pull_request refs/pull/406/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js' scripts/ci/plan/planner.py scripts/ci/plan/artifact-graph.json
# Skip planner test modules when policy-planner-tests is already running the
# full scripts/ci/plan/tests/ suite beside this script (infra#1534).
if [ "${POLICY_PLANNER_TESTS_SEPARATE:-0}" != 1 ]; then
  defer_slow_check python3 "$ROOT/scripts/ci/plan/tests/test_decision_corpus.py"
fi
# The lockfile also pins the compiler the proto crates' build scripts use,
# so it selects the contracts job that holds its output to the pinned buf's.
run_paths_case rust_root pull_request refs/pull/5/head false \
  'contracts contracts_proto policy rust rust_curated_locks rust_workspace transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  Cargo.lock
run_paths_case rust_root_manifest pull_request refs/pull/50/head false \
  'confidential_script_tests go_consumer_interop go_support policy release rust rust_curated_locks rust_workspace security security_js transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  Cargo.toml
run_paths_case rust_root_toolchain pull_request refs/pull/500/head false \
  'policy rust rust_curated_locks rust_workspace transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  rust-toolchain.toml
# clippy.toml sets options for the lints every workspace crate is held to.
run_paths_case rust_root_clippy_config pull_request refs/pull/5020/head false \
  'policy rust rust_curated_locks rust_workspace transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  clippy.toml
run_paths_case rust_workspace_hack_config pull_request refs/pull/5021/head false \
  'policy rust rust_curated_locks rust_workspace transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  .config/hakari.toml
run_paths_case rust_nextest_config pull_request refs/pull/5023/head false \
  'policy rust rust_curated_locks rust_workspace transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  .config/nextest.toml
run_paths_case rust_workspace_hack pull_request refs/pull/5022/head false \
  'policy rust rust_curated_locks rust_workspace transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  crates/codewire-workspace-hack/Cargo.toml crates/codewire-workspace-hack/src/lib.rs
run_paths_case curated_gateway_member_manifest pull_request refs/pull/501/head false \
  'policy rust rust_curated_locks rust_pkg_codewire_credential_broker transport transport_pkg_codewire_daemon transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  crates/codewire-daemon/Cargo.toml
run_paths_case local_vmm_host_source pull_request refs/pull/5011/head false \
  'policy transport transport_pkg_codewire_local_vmm' \
  crates/codewire-local-vmm/src/lib.rs
run_paths_case macos_vz_runner_source pull_request refs/pull/50111/head false \
  'policy transport transport_pkg_codewire_local_vmm' \
  crates/codewire-local-vmm/macos-vz-runner/Sources/CodewireVZRunnerRuntime/Runtime.swift
run_paths_case local_vmm_guest_source pull_request refs/pull/5012/head false \
  'policy transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  crates/codewire-vmm-guest-probe/src/lib.rs
run_paths_case local_vmm_network_fixture pull_request refs/pull/50121/head false \
  'policy transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe rust rust_pkg_codewire_network_session' \
  testdata/local-vm-network/protocol-v2.json
run_paths_case local_vmm_initramfs_builder pull_request refs/pull/5013/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  scripts/ci/verify/build-local-vmm-initramfs.sh
run_paths_case local_vmm_kvm_smoke pull_request refs/pull/5014/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  scripts/ci/verify/smoke-local-vmm-cloud-hypervisor.sh
for kernel_input in scripts/ci/verify/linux-vmm-kernel/x86_64.config \
    scripts/ci/verify/linux-vmm-kernel/arm64.config \
    scripts/ci/verify/linux-vmm-kernel/dax.patch \
    scripts/ci/tests/test-linux-vmm-kernel.py; do
  run_paths_case "local_vmm_kernel_${kernel_input##*/}" pull_request refs/pull/2255/head false \
    'policy security security_js transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
    "$kernel_input"
done
# A release-family test reads these two from the tree.
for kernel_input in scripts/ci/verify/build-linux-vmm-kernel.py \
    scripts/ci/verify/linux-vmm-kernel/provenance.json; do
  run_paths_case "local_vmm_kernel_${kernel_input##*/}" pull_request refs/pull/2255/head false \
    'confidential_script_tests go_consumer_interop go_support policy release security security_js transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
    "$kernel_input"
done
run_paths_case native_local_environment_smoke pull_request refs/pull/5015/head false \
  'policy security security_js transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  scripts/ci/verify/smoke-native-local-environment.sh
run_paths_case shared_stock_ssh_smoke pull_request refs/pull/5016/head false \
  'confidential_script_tests dev_smoke_script_tests go_consumer_interop go_support policy release security security_js transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  scripts/ci/verify/stock-ssh-workload.sh
for ssh_input in scripts/runtime/dev/provider-ssh-smoke.sh scripts/runtime/tests/test-provider-ssh-smoke.sh \
    scripts/runtime/dev/provider-codex-smoke.sh scripts/runtime/dev/provider-codex-workload.sh \
    scripts/runtime/dev/provider-codex-output.py scripts/runtime/tests/test-provider-codex-smoke.sh \
    scripts/runtime/tests/test-provider-codex-workload.py \
    scripts/runtime/dev/provider-anthropic-smoke.sh scripts/runtime/dev/provider-anthropic-workload.sh \
    scripts/runtime/dev/provider-anthropic-output.py scripts/runtime/tests/test-provider-anthropic-smoke.sh \
    scripts/runtime/tests/test-provider-anthropic-workload.py \
    scripts/runtime/dev/provider-openai-smoke.sh scripts/runtime/dev/provider-openai-workload.py \
    scripts/runtime/tests/test-provider-openai-smoke.sh scripts/runtime/tests/test-provider-openai-workload.py \
    scripts/runtime/dev/provider-github-smoke.sh scripts/runtime/dev/provider-github-workload.py \
    scripts/runtime/tests/test-provider-github-smoke.sh scripts/runtime/tests/test-provider-github-workload.py \
    scripts/runtime/dev/private-checkout-smoke.sh scripts/runtime/tests/test-private-checkout-smoke.sh \
    scripts/runtime/dev/smoke-dev-initial-private-checkout.sh scripts/runtime/tests/test-dev-initial-private-checkout.sh \
    scripts/runtime/dev/hosted-checkout-fixture.py scripts/runtime/dev/hosted-checkout-target.sh \
    scripts/runtime/tests/test-hosted-checkout-fixture.py scripts/runtime/dev/testdata/acceptance-identity.json \
    scripts/runtime/dev/smoke-local-platform-sources.sh scripts/runtime/tests/test-local-platform-sources-smoke.sh \
    scripts/runtime/dev/run-secrets-credentials-acceptance.sh scripts/runtime/tests/test-secrets-credentials-acceptance-runner.sh \
    scripts/runtime/dev/native-mesh-listener.py scripts/runtime/tests/test-native-mesh-listener.py \
    scripts/runtime/dev/reliability-canary.py scripts/runtime/tests/test-reliability-canary.py \
    scripts/runtime/dev/computesdk-rollout-soak.py scripts/runtime/tests/test-computesdk-rollout-soak.py \
    scripts/runtime/dev/smoke-dev-combinatorial-matrix.sh scripts/runtime/tests/test-smoke-dev-combinatorial-matrix.sh \
    scripts/runtime/dev/smoke-dev-exec-soak.sh scripts/runtime/tests/test-smoke-dev-exec-soak.sh \
    scripts/runtime/dev/smoke-dev-rollout-under-load.sh scripts/runtime/tests/test-smoke-dev-rollout-under-load.sh \
    scripts/runtime/dev/smoke-metal-v2-release.sh scripts/runtime/tests/test-smoke-metal-v2-release.sh \
    scripts/runtime/dev/chaos-metal-v2.sh scripts/runtime/tests/test-chaos-metal-v2.sh \
    scripts/runtime/dev/run-prerelease-soak-suite.sh scripts/runtime/tests/test-run-prerelease-soak-suite.sh \
    scripts/runtime/tests/fixtures/local-platform/__local-credential-authority; do
  run_paths_case provider_ssh_dev_smoke pull_request refs/pull/5017/head false \
    'policy dev_smoke_script_tests security security_js' "$ssh_input"
done
# Dashboard-owned scripts are outside the JavaScript audit's scanned paths.
for ssh_input in apps/dashboard/scripts/prepare-dev-smoke-browser-auth.ts \
    apps/dashboard/scripts/prepare-dev-smoke-browser-auth.test.ts \
    apps/dashboard/scripts/dev-ux-ownership.ts apps/dashboard/scripts/dev-ux-ownership.test.ts \
    apps/dashboard/scripts/dev-ux-walkthrough.ts; do
  run_paths_case provider_ssh_dev_smoke_dashboard pull_request refs/pull/5017/head false \
    'policy dev_smoke_script_tests' "$ssh_input"
done
run_paths_case application_secret_smoke_fixture pull_request refs/pull/5018/head false \
  'policy dev_smoke_script_tests security security_js' scripts/runtime/tests/test-smoke-dev-application-secrets.sh
run_paths_case curated_derp_member_manifest pull_request refs/pull/502/head false \
  'policy rust_curated_locks transport transport_derp_contract transport_pkg_codewire_derp' \
  crates/codewire-derp/Cargo.toml
run_paths_case curated_derp_lock pull_request refs/pull/504/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests rust_curated_locks' \
  deployments/docker/derp.Cargo.lock
run_paths_case curated_lock_guard pull_request refs/pull/505/head false \
  'policy rust_curated_locks security security_js' \
  scripts/ci/verify/check-curated-rust-locks.sh \
  scripts/ci/tests/test-curated-rust-locks.sh \
  scripts/ci/verify/curated_rust_locks.py \
  scripts/dev/sync-curated-rust-locks.sh \
  scripts/ci/verify/compile-all-targets.sh
run_paths_case rust_toolchain_guard pull_request refs/pull/506/head false \
  'policy security security_js' \
  .gitea/workflows/rust-latest-canary.yaml \
  scripts/ci/verify/check-rust-toolchain.sh \
  scripts/ci/tests/test-rust-toolchain.sh
# The one runtime Cargo profile's guard runs in policy core (#2892).
run_paths_case runtime_profile_guard pull_request refs/pull/2892/head false \
  'policy security security_js' \
  scripts/ci/tests/test-runtime-profile.py
run_paths_case local_rust_cache_helper pull_request refs/pull/2753/head false \
  'policy security security_js' \
  scripts/ci/verify/local-rust-cache.sh \
  scripts/ci/tests/test-local-rust-cache.sh
# The side-by-side runner carries policy core and the release family.
run_paths_case side_by_side_runner pull_request refs/pull/2949/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/verify/side-by-side.sh \
  scripts/ci/tests/test-run-side-by-side.sh
run_paths_case application_migration pull_request refs/pull/6/head false \
  'database policy rust rust_pkg_codewire_server_core service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
  crates/codewire-server-core/migrations/0001_baseline.sql
run_paths_case retired_go_migration_deletion pull_request refs/pull/600/head false \
  'policy' apps/api/db/migrations/0001_baseline.sql
run_paths_case retired_go_harness_deletion pull_request refs/pull/6010/head false \
  'policy' autoagent/agent.py libs/gatewayauth/token.go \
  libs/daemon-proto/gen/daemon/v1/daemon.pb.go
run_paths_case daemon_proto_source pull_request refs/pull/6011/head false \
  'contracts contracts_proto policy rust rust_pkg_codewire_credential_bridge rust_pkg_codewire_credential_broker rust_pkg_codewire_daemon_proto transport transport_pkg_codewire_daemon transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  libs/daemon-proto/proto/daemon/v1/daemon.proto
run_paths_case private_broker_proto_source pull_request refs/pull/6011/head false \
  'contracts contracts_proto policy rust rust_pkg_codewire_credential_bridge rust_pkg_codewire_credential_broker rust_pkg_codewire_daemon_proto transport transport_pkg_codewire_daemon transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  libs/daemon-proto/proto/broker/v1/broker.proto
run_paths_case neutral_credential_bridge_proto_source pull_request refs/pull/6011/head false \
  'contracts contracts_proto go_consumer_interop go_support policy rust rust_pkg_codewire_cli rust_pkg_codewire_credential_bridge rust_pkg_codewire_credential_broker rust_pkg_codewire_credential_service rust_pkg_codewire_daemon rust_pkg_codewire_daemon_proto rust_pkg_codewire_local_credentials rust_pkg_codewire_local_vmm rust_pkg_codewire_proto transport transport_pkg_codewire_daemon transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  proto/codewire/bridge/v1/bridge.proto
run_paths_case private_broker_proto_rust_module pull_request refs/pull/6011/head false \
  'policy rust rust_pkg_codewire_credential_bridge rust_pkg_codewire_credential_broker rust_pkg_codewire_daemon_proto rust_pkg_codewire_server_core transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  crates/codewire-daemon-proto/src/lib.rs
run_paths_case broker_daemon_transport_consumer pull_request refs/pull/6011/head false \
  'policy rust rust_pkg_codewire_credential_broker transport transport_pkg_codewire_daemon transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  crates/codewire-daemon/src/client.rs
run_paths_case material_free_credential_bridge pull_request refs/pull/6011/head false \
  'policy rust rust_pkg_codewire_credential_bridge rust_pkg_codewire_credential_broker transport transport_pkg_codewire_daemon transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  crates/codewire-credential-bridge/src/lib.rs
run_paths_case concrete_platform_credential_service pull_request refs/pull/6011/head false \
  'database policy rust rust_pkg_codewire_credential_service' \
  crates/codewire-credential-service/src/authority.rs
# A file another crate compiles in with include_str! selects that crate (and,
# with a real crate graph, its dependents): the codewire crate's test reads the
# service's wire.rs, and #6244 changed wire.rs with no codewire test selected
# (infra#1534).
run_paths_case embedded_credential_service_wire pull_request refs/pull/6244/head false \
  'database policy rust rust_pkg_codewire rust_pkg_codewire_credential_service' \
  crates/codewire-credential-service/src/mutation/wire.rs
# A file a CI-script test reads from the checkout selects the family that runs
# the test: #6272 changed the pod-runtime pin, test-pod-runtime-image-pin.sh
# then copied it from the tree, and no run selected that test (infra#1534).
# A fixture tree holds the case, since that test no longer reads the pin
# (#6296): a shell test reads through "$ROOT/PATH" and a Python test through
# ROOT / "PATH", and each selects the family whose runner function lists it.
# A path a test only names is not a read.
# script_test_unlisted_reader, below, covers a reader no family lists.
reader_root="$TMP/script_test_readers.repo"
mkdir -p "$reader_root/scripts/ci/tests" "$reader_root/scripts/ci/verify"
# Its own repository, so the selector reads this tree, not the checkout that
# holds $TMP. The read lines are built here, so this file never reads the
# paths itself.
git init -q "$reader_root"
root_name=ROOT
cat > "$reader_root/scripts/ci/verify/run-product-verification.sh" <<'EOF'
run_release() {
  scripts/ci/tests/test-reads-pod-runtime-pin.sh
}
run_ci_script_tests() {
  python3 -B scripts/ci/tests/test-reads-plugin-pin.py
}
EOF
printf 'cat "$%s/%s"\n' "$root_name" deployments/k8s/orchestration/pod-runtime-image.digest \
  > "$reader_root/scripts/ci/tests/test-reads-pod-runtime-pin.sh"
printf 'print((%s / "deployments" / "%s").read_text())\n' "$root_name" \
  k8s/kvm-device-plugin/image.digest > "$reader_root/scripts/ci/tests/test-reads-plugin-pin.py"
printf 'echo %s\ncat "${%s}/%s"\n' deployments/k8s/egress/network-policy.yaml "$root_name" \
  apps/cli/install.sh > "$reader_root/scripts/ci/tests/test-unlisted-reader.sh"
SELECTOR_CASE_ROOT="$reader_root" \
  run_paths_case script_test_shell_reader pull_request refs/pull/6272/head false \
  'confidential_script_tests deploy go_consumer_interop go_support policy release' \
  deployments/k8s/orchestration/pod-runtime-image.digest
SELECTOR_CASE_ROOT="$reader_root" \
  run_paths_case script_test_python_reader pull_request refs/pull/6273/head false \
  'ci_script_tests deploy policy' \
  deployments/k8s/kvm-device-plugin/image.digest
SELECTOR_CASE_ROOT="$reader_root" \
  run_paths_case script_test_named_not_read pull_request refs/pull/6288/head false \
  'deploy policy security security_idp_kek security_js' \
  deployments/k8s/egress/network-policy.yaml
# The scan reads only regular files: a candidate's test that is a FIFO would
# block the step, and one that is a symlink is not the candidate's text. Here
# a FIFO and a symlink to a reader of the pin are skipped, so the pin selects
# only its own families, and the selector ends within its bound.
# The fixture lives outside the checkout, so no other check that walks the
# tree meets the FIFO, and is removed as soon as the selector ends.
special_root="$(mktemp -d)"
mkdir -p "$special_root/repo/scripts/ci/tests" "$special_root/repo/scripts/ci/verify"
git init -q "$special_root/repo"
printf 'run_release() {\n  scripts/ci/tests/test-link-reader.sh\n}\n' \
  > "$special_root/repo/scripts/ci/verify/run-product-verification.sh"
printf 'cat "$%s/%s"\n' "$root_name" deployments/k8s/orchestration/pod-runtime-image.digest \
  > "$special_root/link-target.sh"
ln -s "$special_root/link-target.sh" "$special_root/repo/scripts/ci/tests/test-link-reader.sh"
mkfifo "$special_root/repo/scripts/ci/tests/test-fifo-reader.sh"
printf '%s\n' deployments/k8s/orchestration/pod-runtime-image.digest > "$special_root/paths"
special_status=0
special_output="$(cd "$special_root/repo" && timeout 60 env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  PATH="$EDGELESS_CARGO:$PATH" GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/6272/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$special_root/paths")" || special_status=$?
rm -rf -- "$special_root"
[ "$special_status" -eq 0 ] || {
  echo "the script test scan did not end on a FIFO or symlinked test (exit $special_status)" >&2
  exit 1
}
assert_tokens script_test_special_files 'deploy policy' "$special_output"
run_paths_case credential_service_kind_entrypoint_without_opt_in pull_request refs/pull/6011/head false \
  'database policy rust rust_pkg_codewire_credential_service' \
  crates/codewire-credential-service/src/runtime/kind.rs
run_paths_case credential_service_kind_entrypoint_with_opt_in pull_request refs/pull/6011/head true \
  'database edge_kind kind policy rust rust_pkg_codewire_credential_service' \
  crates/codewire-credential-service/src/runtime/kind.rs
run_paths_case credential_service_kind_runtime_without_opt_in pull_request refs/pull/6011/head false \
  'database policy rust rust_pkg_codewire_credential_service' \
  crates/codewire-credential-service/src/runtime/kind/provider.rs
run_paths_case credential_service_kind_runtime_with_opt_in pull_request refs/pull/6011/head true \
  'database edge_kind kind policy rust rust_pkg_codewire_credential_service' \
  crates/codewire-credential-service/src/runtime/kind/provider.rs
run_paths_case shared_credential_tls_source pull_request refs/pull/6011/head false \
  'database policy rust rust_pkg_codewire_credential_service rust_pkg_codewire_tls transport' \
  crates/codewire-tls/src/files.rs
run_paths_case shared_credential_tls_manifest pull_request refs/pull/6011/head false \
  'database policy rust rust_curated_locks rust_pkg_codewire_credential_service rust_pkg_codewire_tls transport' \
  crates/codewire-tls/Cargo.toml
run_paths_case self_contained_go_workspace pull_request refs/pull/6012/head false \
  'go_consumer_interop go_support go_tailnet policy sdk_go security security_go' \
  go.work
run_paths_case retired_go_application_deletion pull_request refs/pull/604/head false \
  'policy' apps/api/internal/db/pool.go
run_paths_case billing_seed_fixture pull_request refs/pull/601/head false \
  'policy service_billing service_integration' tests/fixtures/billing/seed.sql
run_paths_case coordinator_seed_fixture pull_request refs/pull/602/head false \
  'policy service_coordinator service_integration' tests/fixtures/coordinator/seed.sql
run_paths_case orchestration_seed_fixture pull_request refs/pull/603/head false \
  'policy service_integration service_orchestration' tests/fixtures/orchestration/seed.sql
run_paths_case application_schema_fingerprint pull_request refs/pull/60/head false \
  'database policy rust rust_pkg_codewire_server_core service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
  crates/codewire-server-core/tests/data/application_schema_fingerprint.sql
for lifecycle_input in tests/org_deletion_lifecycle.rs tests/org_deletion_lifecycle/account_deletion.rs; do
  run_paths_case server_core_lifecycle_test pull_request refs/pull/6010/head false \
    'database policy rust rust_pkg_codewire_server_core' \
    "crates/codewire-server-core/$lifecycle_input"
done
run_paths_case server_core_migration_database_test pull_request refs/pull/6010/head false \
  'database policy rust rust_pkg_codewire_server_core' \
  crates/codewire-server-core/src/migrate/tests/session_mutation.rs
for oauth_input in tests/oauth_bearer_auth.rs tests/oauth_bearer_auth/authority.rs; do
  run_paths_case server_core_oauth_publication_test pull_request refs/pull/6010/head false \
    'database policy rust rust_pkg_codewire_server_core' \
    "crates/codewire-server-core/$oauth_input"
done
for oauth_input in src/auth.rs src/auth/oauth_authority.rs src/connect.rs; do
  run_paths_case server_core_oauth_publication_source pull_request refs/pull/6010/head false \
    'database policy rust rust_pkg_codewire_server_core service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
    "crates/codewire-server-core/$oauth_input"
done
run_paths_case server_core_runtime_source pull_request refs/pull/6011/head false \
  'policy rust rust_pkg_codewire_server_core service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
  crates/codewire-server-core/src/lib.rs
run_paths_case rust_migration_database pull_request refs/pull/61/head false \
  'database policy rust rust_pkg_codewire_billing service_billing service_integration' \
  crates/codewire-billing/src/subscription_migration.rs
for audit_input in src/audit.rs src/audit/store.rs src/audit/store_database_tests.rs; do
  run_paths_case orchestration_audit_log_core pull_request refs/pull/6227/head false \
    'database policy rust rust_pkg_codewire_orchestration_core service_integration service_orchestration' \
    "crates/codewire-orchestration-core/$audit_input"
done
for audit_input in src/audit_reports.rs src/audit_reports/database_tests.rs; do
  run_paths_case orchestration_audit_log pull_request refs/pull/6227/head false \
    'database policy rust rust_pkg_codewire_orchestration service_integration service_orchestration' \
    "crates/codewire-orchestration/$audit_input"
done
run_paths_case orchestration_service pull_request refs/pull/7/head false \
  'policy rust rust_pkg_codewire_orchestration service_integration service_orchestration' \
  crates/codewire-orchestration/src/api/environments.rs
for profile_input in src/access_profiles.rs src/connect/access_profiles.rs tests/access_profiles.rs tests/access_profiles_support/mod.rs tests/access_profiles_timeout/mod.rs tests/access_profiles_destroy/mod.rs src/connect/credentials.rs tests/credentials.rs tests/credentials_support/mod.rs; do
  run_paths_case public_platform_access_profiles pull_request refs/pull/72/head false \
    'database policy rust rust_pkg_codewire_orchestration service_integration service_orchestration' \
    "crates/codewire-orchestration/$profile_input"
done
run_paths_case public_platform_access_profiles_core pull_request refs/pull/72/head false \
  'database policy rust rust_pkg_codewire_orchestration_core service_integration service_orchestration' \
  crates/codewire-orchestration-core/src/credentials.rs
run_paths_case public_platform_access_profiles_worker pull_request refs/pull/72/head false \
  'database policy rust rust_pkg_codewire_orchestration_worker service_integration service_orchestration' \
  crates/codewire-orchestration-worker/src/lifecycle/mod.rs
run_paths_case credential_kind_fixtures pull_request refs/pull/721/head false \
  'policy security security_js' scripts/ci/tests/test-kind-codex-session.py scripts/ci/tests/test-kind-codex-login.py \
  scripts/ci/tests/test-kind-claude-login.py scripts/ci/tests/test-kind-credentials.py
run_paths_case orchestration_wire_contract pull_request refs/pull/71/head false \
  'policy rust rust_pkg_codewire_orchestration service_integration service_orchestration' \
  crates/codewire-orchestration/tests/wire_contract.rs \
  crates/codewire-orchestration/tests/wire_contract/environment.rs
run_paths_case shared_platform_identity pull_request refs/pull/711/head false \
  'database policy rust rust_pkg_codewire_credential_broker rust_pkg_codewire_orchestration rust_pkg_codewire_orchestration_core rust_pkg_codewire_orchestration_worker rust_pkg_codewire_platform_credentials rust_pkg_codewire_protected_store service_integration service_orchestration' \
  crates/codewire-protected-store/src/openbao_workload_identity.rs
for primitive_input in src/secret_envelope.rs src/lib.rs Cargo.toml; do
  run_paths_case shared_platform_envelope pull_request refs/pull/712/head false \
    'database policy rust rust_pkg_codewire_credential_broker rust_pkg_codewire_orchestration rust_pkg_codewire_orchestration_core rust_pkg_codewire_orchestration_worker rust_pkg_codewire_platform_credentials rust_pkg_codewire_protected_store service_integration service_orchestration service_temporal' \
    "crates/codewire-protected-store/$primitive_input"
done
for store_consumer in postgres_secrets.rs postgres_secrets/binding.rs tenant_secret_teardown.rs; do
  run_paths_case platform_store_consumer pull_request refs/pull/713/head false \
    'database policy rust rust_pkg_codewire_orchestration_worker service_integration service_orchestration service_temporal' \
    "crates/codewire-orchestration-worker/src/worker/$store_consumer"
done
run_paths_case billing_contract pull_request refs/pull/8/head false \
  'policy rust rust_pkg_codewire_billing service_billing service_integration' \
  crates/codewire-billing/src/connect/billing.rs
run_paths_case retired_billing_driver_deletion pull_request refs/pull/800/head false \
  'policy security security_go service_billing service_integration' \
  tests/contract/billing/billing_test.go
run_paths_case retired_file_contract_deletion pull_request refs/pull/80/head false \
  'policy security security_go' \
  tests/contract/file/file_connect_test.go
run_paths_case idp_service pull_request refs/pull/81/head false \
  'policy rust rust_pkg_codewire_idp service_idp service_integration' \
  crates/codewire-idp/src/routes.rs
run_paths_case coordinator_service pull_request refs/pull/82/head false \
  'policy service_coordinator service_integration transport transport_pkg_codewire_coordinator' \
  crates/codewire-coordinator/src/connect.rs
run_paths_case dormant_coordinator_driver pull_request refs/pull/821/head false \
  'policy security security_go' tests/contract/coordinator/connect_test.go
run_paths_case retired_connectcore_deletion pull_request refs/pull/83/head false \
  'policy security security_go service_billing service_connectcore service_integration service_orchestration' \
  tests/contract/connectcore/connectcore_test.go
run_paths_case integration_service_harness pull_request refs/pull/831/head false \
  'database policy security security_js service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
  scripts/ci/verify/run-integration-verification.sh
# The integration lane lock and service-ownership helper (#2755) is part of
# the same harness.
run_present_paths_case integration_lane_lock pull_request refs/pull/2755/head false \
  'database policy security security_js service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
  scripts/ci/verify/integration-lane.py
# So is the check that every database test runs in exactly one database suite.
run_present_paths_case database_test_coverage pull_request refs/pull/2755/head false \
  'database policy security security_js service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
  scripts/ci/verify/database-test-coverage.py
run_paths_case temporal_service pull_request refs/pull/84/head false \
  'policy rust rust_pkg_codewire_orchestration_worker service_integration service_orchestration service_temporal' \
  crates/codewire-orchestration-worker/src/worker/create.rs
# The dashboard's setup_progress tests include_str! the setup worker (#3772),
# so a change to it alone also runs the dashboard tests.
run_paths_case setup_worker_dashboard_contract pull_request refs/pull/4748/head false \
  'policy rust rust_pkg_codewire_orchestration_worker service_integration service_orchestration service_temporal web rust_pkg_codewire_dashboard_core rust_pkg_codewire_dashboard_web' \
  crates/codewire-orchestration-worker/src/worker/setup.rs
run_paths_case temporal_fencing_kind_driver pull_request refs/pull/842/head false \
  'policy rust rust_pkg_codewire_orchestration service_integration service_orchestration' \
  crates/codewire-orchestration/src/bin/temporal-fencing-smoke.rs
run_paths_case file_service_kind_driver pull_request refs/pull/843/head false \
  'policy rust rust_pkg_codewire_orchestration service_integration service_orchestration' \
  crates/codewire-orchestration/src/bin/file-service-smoke.rs
run_paths_case reconciler_ttl_kind_driver pull_request refs/pull/844/head false \
  'ci_script_tests policy rust rust_pkg_codewire_orchestration security security_js service_integration service_orchestration' \
  crates/codewire-orchestration/src/bin/reconciler-ttl-smoke.rs
run_paths_case kind_harness pull_request refs/pull/845/head false \
  'policy security security_js web' \
  scripts/ci/verify/kind-e2e.sh \
  scripts/ci/verify/kind/common.sh \
  scripts/ci/verify/kind/suites/integrated.sh \
  scripts/ci/verify/kind/suites/final-fencing.sh \
  scripts/ci/verify/kind/suites/runtime-acceptance.sh \
  scripts/ci/tests/test-kind-e2e-cleanup.sh \
  scripts/ci/tests/test-kind-e2e-suites.sh \
  scripts/ci/tests/test-kind-forwards.sh
run_paths_case kind_harness_opt_in pull_request refs/pull/846/head true \
  'edge_kind kind policy security security_js' \
  scripts/ci/verify/kind/suites/final-fencing.sh \
  scripts/ci/verify/kind/suites/runtime-acceptance.sh
run_paths_case kind_fixture_only pull_request refs/pull/847/head false \
  'policy security security_js' \
  scripts/ci/tests/test-kind-e2e-suites.sh \
  scripts/ci/tests/test-kind-forwards.sh \
  scripts/ci/tests/test-kind-trust-roots.sh
for kind_runtime_fixture in test-kind-cw-runtime.py test-kind-cw-runtime-probe.py; do
  run_paths_case "${kind_runtime_fixture%.py}_pr" pull_request refs/pull/8471/head false \
    'policy security security_js' "scripts/ci/tests/$kind_runtime_fixture"
  run_paths_case "${kind_runtime_fixture%.py}_opt_in" pull_request refs/pull/8472/head true \
    'edge_kind policy security security_js' "scripts/ci/tests/$kind_runtime_fixture"
  run_paths_case "${kind_runtime_fixture%.py}_main" push refs/heads/main false \
    'edge_kind policy security security_js' "scripts/ci/tests/$kind_runtime_fixture"
done
run_paths_case kind_runtime_fixture_mixed_opt_in pull_request refs/pull/8473/head true \
  'edge_kind kind policy security security_js web' \
  scripts/ci/tests/test-kind-cw-runtime.py \
  scripts/ci/tests/test-kind-cw-runtime-probe.py \
  scripts/ci/verify/kind/suites/integrated.sh
run_paths_case temporal_shared_fixture pull_request refs/pull/841/head false \
  'policy service_billing service_integration service_orchestration service_temporal' \
  tests/e2e/flip-state.env
run_paths_case nats_service pull_request refs/pull/85/head false \
  'policy service_coordinator service_integration service_nats transport transport_pkg_codewire_coordinator' \
  crates/codewire-coordinator/src/nats.rs
# The shared Mesh registry's two-replica tests run against NATS (#3542).
run_paths_case mesh_shared_registry pull_request refs/pull/85/head false \
  'policy service_integration service_nats transport transport_pkg_codewire_mesh' \
  crates/codewire-mesh/src/mesh_coordinate/shared.rs
run_paths_case retired_apikey_smoke pull_request refs/pull/86/head false \
  'policy security security_js' \
  scripts/runtime/tests/test-apikey-smoke.sh
run_paths_case retired_go_e2e_source pull_request refs/pull/87/head false \
  'policy' \
  apps/api/internal/e2e/env_api_rust_test.go
run_paths_case rust_tailnet pull_request refs/pull/9/head false \
  'policy transport transport_pkg_codewire_tailnet' \
  crates/codewire-tailnet/src/lib.rs
# The two security-boundary tests that run outside the package archive: the
# daemon's stock-gh ingress (gh pinned by the workspace image) and the egress
# broker's host-interface refusal (in a private network namespace).
run_paths_case stock_gh_pin pull_request refs/pull/9/head false \
  'policy rust rust_pkg_codewire_daemon security security_js' \
  scripts/ci/setup/fetch-pinned-gh.sh
# Its parse of the image's pin, also run by any image change (policy).
run_paths_case stock_gh_pin_parse pull_request refs/pull/9/head false \
  'policy security security_js' \
  scripts/ci/tests/test-fetch-pinned-gh.sh
run_paths_case public_netns_runner pull_request refs/pull/9/head false \
  'policy rust rust_pkg_codewire_cli_bin security security_js' \
  scripts/ci/verify/run-in-public-netns.sh
# The relay client and the tunnel also run through the real relay binary
# beside the DERP contract (run_tailnet_real_derp).
run_paths_case rust_tailnet_relay pull_request refs/pull/9/head false \
  'policy transport transport_derp_contract transport_pkg_codewire_tailnet' \
  crates/codewire-tailnet/src/derp/tests.rs crates/codewire-tailnet/src/conn/tests.rs
run_paths_case rust_netstack pull_request refs/pull/90/head false \
  'policy transport transport_pkg_codewire_netstack transport_pkg_codewire_tailnet' \
  crates/codewire-netstack/src/lib.rs
# The shared network session proves both halves that run it.
run_paths_case rust_network_session pull_request refs/pull/92/head false \
  'policy rust rust_pkg_codewire_network_session transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  crates/codewire-network-session/src/lib.rs
run_paths_case rust_derp pull_request refs/pull/91/head false \
  'policy transport transport_derp_contract transport_pkg_codewire_derp' \
  crates/codewire-derp/src/lib.rs
run_paths_case go_tailnet pull_request refs/pull/10/head false \
  'go_support go_tailnet policy' \
  libs/tailnet/peer.go
run_paths_case tailscale_golden pull_request refs/pull/10/head false \
  'go_support go_tailnet policy security security_go transport transport_pkg_codewire_tailnet' \
  tests/contract/tailscalegolden/golden_test.go tests/fixtures/tailnet/tailscale_golden.json
run_paths_case derp_contract pull_request refs/pull/101/head false \
  'policy security security_go transport transport_derp_contract transport_pkg_codewire_derp' \
  tests/contract/derp/derp_test.go
run_paths_case proto pull_request refs/pull/11/head false \
  'contracts contracts_proto go_consumer_interop go_support policy sdk_go sdk_python sdk_ts' \
  proto/codewire/v1/api_key.proto
# Every v1 schema runs the SDKs: #5270's network_policy.proto field skipped
# them on its PR and failed the TS descriptor coverage on main.
run_paths_case network_policy_proto pull_request refs/pull/5270/head false \
  'contracts contracts_proto go_consumer_interop go_support policy sdk_go sdk_python sdk_ts' \
  proto/codewire/v1/network_policy.proto
run_paths_case common_proto pull_request refs/pull/109/head false \
  'contracts contracts_proto go_consumer_interop go_support policy rust rust_pkg_codewire rust_pkg_codewire_cli rust_pkg_codewire_client rust_pkg_codewire_dashboard_core rust_pkg_codewire_dashboard_web rust_pkg_codewire_orchestration rust_pkg_codewire_orchestration_core rust_pkg_codewire_orchestration_worker rust_pkg_codewire_project_proto rust_pkg_codewire_proto sdk_go sdk_python sdk_ts transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe web' \
  proto/codewire/v1/common.proto
run_paths_case environment_proto pull_request refs/pull/110/head false \
  'contracts contracts_proto go_consumer_interop go_support policy rust rust_pkg_codewire rust_pkg_codewire_cli rust_pkg_codewire_client rust_pkg_codewire_dashboard_core rust_pkg_codewire_dashboard_web rust_pkg_codewire_orchestration rust_pkg_codewire_orchestration_core rust_pkg_codewire_orchestration_worker rust_pkg_codewire_proto sdk_go sdk_python sdk_ts transport transport_pkg_codewire_local_vmm web' \
  proto/codewire/v1/environment.proto
run_paths_case preset_proto pull_request refs/pull/1101/head false \
  'contracts contracts_proto go_consumer_interop go_support policy rust rust_pkg_codewire rust_pkg_codewire_cli rust_pkg_codewire_client rust_pkg_codewire_dashboard_core rust_pkg_codewire_dashboard_web rust_pkg_codewire_orchestration rust_pkg_codewire_orchestration_core rust_pkg_codewire_orchestration_worker rust_pkg_codewire_proto sdk_go sdk_python sdk_ts web' \
  proto/codewire/v1/preset.proto
run_paths_case admin_rust_proto_boundary pull_request refs/pull/1111/head false \
  'contracts contracts_proto policy rust rust_pkg_codewire_admin_proto rust_pkg_codewire_cli_bin security security_js' \
  crates/codewire-admin-proto/Cargo.toml \
  scripts/ci/tests/test-admin-proto-boundary.sh
run_paths_case admin_boundary_guard pull_request refs/pull/11110/head false \
  'policy rust rust_pkg_codewire_cli_bin security security_js' \
  scripts/ci/tests/test-admin-proto-boundary.sh
run_paths_case admin_proto_crate pull_request refs/pull/11111/head false \
  'ci_script_tests contracts contracts_proto policy rust rust_pkg_codewire_admin_proto' \
  crates/codewire-admin-proto/build.rs
run_paths_case customer_proto_crate pull_request refs/pull/11112/head false \
  'ci_script_tests contracts contracts_proto policy rust rust_pkg_codewire_proto' \
  crates/codewire-proto/build.rs
run_paths_case google_rpc_ts_template pull_request refs/pull/1114/head false \
  'contracts contracts_proto go_consumer_interop go_support policy' \
  proto/buf.gen.google-rpc-ts.yaml
run_paths_case google_rpc_python_template pull_request refs/pull/1115/head false \
  'contracts contracts_proto go_consumer_interop go_support policy' \
  proto/buf.gen.google-rpc-python.yaml
run_paths_case edge_ownership pull_request refs/pull/114/head false \
  'contracts contracts_proto policy security security_js' scripts/checks/contracts/connect-edge-ownership.json
run_paths_case proto_breaking_policy pull_request refs/pull/1141/head false \
  'contracts contracts_proto policy security security_js' \
  scripts/checks/proto_breaking.py \
  scripts/checks/contracts/proto-breaking-preimages.sha256
run_paths_case local_runtime_contract pull_request refs/pull/1143/head false \
  'contracts contracts_proto policy transport transport_pkg_codewire_local_vmm' \
  crates/codewire-local-vmm/proto/buf.yaml \
  crates/codewire-local-vmm/proto/codewire/local/v1/control.proto
run_paths_case local_runtime_oldest_contract pull_request refs/pull/1144/head false \
  'contracts contracts_proto policy security security_js' \
  scripts/checks/contracts/local-runtime-oldest/codewire/local/v1/control.proto
run_paths_case proto_retirement_ledger_transition pull_request refs/pull/1142/head false \
  'contracts contracts_proto policy security security_js' \
  scripts/checks/contracts/proto-retirements.sha256
run_paths_case generated_connect_go pull_request refs/pull/111/head false \
  'contracts contracts_proto go_consumer_interop go_support policy security security_go' libs/gen-go/codewire/v1/api_key.pb.go
run_paths_case retired_generated_connect_oracle_go pull_request refs/pull/1110/head false \
  'policy' \
  apps/api/gen/coordinator/v1/coordinator.pb.go
run_paths_case generated_connect_ts pull_request refs/pull/112/head false \
  'contracts contracts_proto policy' \
  packages/codewire-proto-ts/src/gen/codewire/v1/api_key_pb.ts
run_paths_case generated_google_rpc_ts pull_request refs/pull/1124/head false \
  'contracts contracts_proto policy' \
  packages/codewire-proto-ts/src/gen/google/rpc/error_details_pb.ts
run_paths_case generated_connect_python pull_request refs/pull/113/head false \
  'contracts contracts_proto policy' libs/gen-python/codewire/v1/api_key_pb2.py
run_paths_case permanent_raw_policy_guard pull_request refs/pull/117/head false \
  'policy security security_js' scripts/checks/contracts/permanent-raw-surface-policy.json
run_present_paths_case design_token_policy pull_request refs/pull/2203/head false \
  'policy security security_js' scripts/checks/contracts/design-token-policy.json
run_present_paths_case credential_words_policy pull_request refs/pull/4938/head false \
  'policy security security_js' scripts/checks/contracts/credential-words.json
run_present_paths_case design_token_guard_module pull_request refs/pull/22032/head false \
  'contracts contracts_proto deploy go_consumer_interop go_support policy release confidential_script_tests security security_idp_kek security_js' \
  scripts/checks/repo_policy/design_tokens.py
run_present_paths_case design_system_stylesheets pull_request refs/pull/22034/head false \
  'policy security security_js web rust rust_pkg_codewire_dashboard_web' packages/codewire-design/styles.css packages/codewire-design/routes/settings.css
run_paths_case retired_openapi_deletions pull_request refs/pull/1175/head false \
  'policy security security_js' openapi.json crates/codewire-api-contract/src/lib.rs \
  crates/codewire-api-types/src/lib.rs crates/codewire-core/src/lib.rs \
  libs/api-client-go/client_gen.go libs/api-client-python/pyproject.toml \
  libs/api-client-ts/package.json packages/codewire-types/package.json
run_paths_case mesh_policy_guard pull_request refs/pull/1171/head false \
  'policy security security_js' scripts/checks/contracts/mesh-final-surface-policy.json
run_paths_case mesh_policy_go_sdk pull_request refs/pull/1172/head false \
  'go_consumer_interop go_support policy sdk_go security security_go security_js' \
  scripts/checks/contracts/mesh-final-surface-policy.json \
  libs/sdk-go/mesh_networks.go
run_paths_case mesh_policy_rust_client pull_request refs/pull/1173/head false \
  'policy rust rust_pkg_codewire security security_js' \
  scripts/checks/contracts/mesh-final-surface-policy.json \
  crates/codewire/src/mesh.rs
run_paths_case mesh_policy_runtime pull_request refs/pull/1174/head false \
  'policy security security_js transport transport_pkg_codewire_mesh' \
  scripts/checks/contracts/mesh-final-surface-policy.json \
  crates/codewire-mesh/src/server.rs
run_paths_case mesh_store_database pull_request refs/pull/1175/head false \
  'database policy transport transport_pkg_codewire_mesh' \
  crates/codewire-mesh/src/store.rs
run_paths_case cache_index_database pull_request refs/pull/1176/head false \
  'database policy rust rust_pkg_codewire_cache' \
  crates/codewire-cache/src/index.rs
run_paths_case package_contract_tooling pull_request refs/pull/118/head false \
  'contracts contracts_proto policy security security_js web' \
  package.json
run_paths_case generic_package pull_request refs/pull/119/head false \
  'policy web' packages/shared/src/index.ts
run_paths_case dashboard pull_request refs/pull/12/head false \
  'ci_script_tests policy security security_js web' apps/dashboard/playwright.config.ts
# Browser specs run only under Edge/Kind: a push to main runs Kind for them,
# and a pull request runs Kind only when opted in.
run_paths_case dashboard_e2e_pull_request pull_request refs/pull/12/head false \
  'policy web' apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts
run_paths_case dashboard_e2e_pull_request_opt_in pull_request refs/pull/12/head true \
  'edge_kind kind policy web' apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts
run_paths_case dashboard_e2e_push push refs/heads/main false \
  "edge_kind ${MAIN_PUSH_KIND} policy web" apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts
run_paths_case dashboard_browser_gate pull_request refs/pull/1202/head false \
  'policy security security_js web' scripts/ci/tests/test-dashboard-browser-gate.sh
run_paths_case dashboard_design_preview pull_request refs/pull/120/head false \
  'policy security security_js web' scripts/dev/design-system-server.py
run_paths_case design_fixture_spec_push push refs/heads/main false \
  'policy web' apps/dashboard/e2e/ssr-dashboard.design-system.ssr.ts
run_paths_case design_fixture_spec_kind_opt_in pull_request refs/pull/2206/head true \
  'policy web' apps/dashboard/e2e/ssr-dashboard.date-picker.ssr.ts
run_paths_case design_fixture_list_push push refs/heads/main false \
  "edge_kind ${MAIN_PUSH_KIND} policy web" apps/dashboard/e2e/helpers/design-fixtures.ts
run_paths_case design_fixture_runner pull_request refs/pull/2203/head false \
  'policy security security_js web' scripts/ci/verify/run-design-fixtures.sh
run_paths_case design_fixture_runner_test pull_request refs/pull/2204/head false \
  'policy security security_js web' scripts/ci/tests/test-run-design-fixtures.sh
run_paths_case design_fixture_browser_runtime pull_request refs/pull/2205/head false \
  'policy security security_js web' scripts/ci/verify/playwright-browser-runtime.sh
run_paths_case marketing_brand_assets pull_request refs/pull/1201/head false \
  'policy web' favicon.svg logo/wordmark.svg
# The Zola docs site selects the docs family (a Zola build and its link
# check), never the dashboard browser gate in web (#3021). The JavaScript
# audit still scans its templates and static script.
run_paths_case docs_site_page pull_request refs/pull/3021/head false \
  'docs policy security security_js' apps/docs/zola/content/cli/overview.md
run_paths_case docs_site_sources push refs/heads/main false \
  'docs policy security security_js' \
  apps/docs/zola/templates/base.html apps/docs/zola/static/search.js \
  apps/docs/zola/routes.toml apps/docs/zola/config.toml
run_paths_case docs_site_outside_zola pull_request refs/pull/3021/head false \
  'docs policy' apps/docs/astro.config.mjs
run_paths_case docs_and_dashboard pull_request refs/pull/3021/head false \
  'ci_script_tests docs policy security security_js web' \
  apps/docs/zola/content/_index.md apps/dashboard/playwright.config.ts
run_paths_case dashboard_runtime_inventory pull_request refs/pull/121/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security web' \
  apps/dashboard/runtime-inventory.json
run_paths_case dashboard_rust_route pull_request refs/pull/122/head false \
  'deploy policy rust rust_pkg_codewire_dashboard_web security security_js web' \
  crates/codewire-dashboard-web/src/docs.rs
run_paths_case dashboard_rust_surface pull_request refs/pull/1221/head false \
  'deploy policy rust rust_pkg_codewire_dashboard_web security security_js web' \
  crates/codewire-dashboard-web/src/routes/environments.rs \
  crates/codewire-dashboard-web/templates/dashboard.html \
  crates/codewire-dashboard-web/assets/htmx-2.0.10.min.js
run_paths_case dashboard_image_verifier pull_request refs/pull/123/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js web' \
  scripts/ci/verify/dashboard-image.sh
run_paths_case dashboard_sandbox_image_inputs pull_request refs/pull/1231/head false \
  'database policy rust rust_pkg_codewire_orchestration_core service_integration service_orchestration' \
  crates/codewire-orchestration-core/src/sandbox/mod.rs \
  crates/codewire-orchestration-core/src/sandbox/template.rs \
  crates/codewire-orchestration-core/src/sandbox/template/network.rs
run_paths_case local_image_verifiers pull_request refs/pull/1231/head false \
  'policy security security_js' \
  scripts/ci/images/build-local-image.sh \
  scripts/ci/tests/test-build-local-image.sh \
  scripts/ci/tests/test-workspace-agent-contract.sh \
  scripts/ci/tests/test-workspace-image-artifact.py \
  scripts/ci/verify/workspace-image-artifact.py \
  scripts/ci/verify/rehearse-build-local-image.sh \
  scripts/ci/verify/verify-workspace-image.sh \
  scripts/ci/verify/workspace-agent-contract.sh
run_paths_case javascript_dependency_inputs pull_request refs/pull/120/head false \
  'contracts contracts_proto policy sdk_ts security security_js web' \
  apps/dashboard/package.json \
  packages/codewire-proto-ts/package.json \
  libs/sdk-ts/package-lock.json
run_paths_case vendored_browser_manifest pull_request refs/pull/1201/head false \
  'policy security security_js' .supplychain/vendor-artifacts.json
run_paths_case vendored_bundle_manifest pull_request refs/pull/1202/head false \
  'policy security security_js' .supplychain/vendor-bundles.json
run_paths_case vendored_image_manifest pull_request refs/pull/1203/head false \
  'policy security security_js' .supplychain/vendor-images.json
run_paths_case sdk_go pull_request refs/pull/13/head false \
  'go_consumer_interop go_support policy sdk_go security security_go' libs/sdk-go/client.go
# run_security's staticcheck, govulncheck and gosec cover every Go module in
# GO_MODULE_DIRS, so the selector's security case must name each one's Go
# sources: a libs/sdk-go change once reached main without staticcheck.
go_modules="$(sed -n '/^GO_MODULE_DIRS=(/,/^)/s/^  \([^ ]*\)$/\1/p' "$ROOT/scripts/ci/verify/run-product-verification.sh")"
[ -n "$go_modules" ] || { echo "::error::no GO_MODULE_DIRS in run-product-verification.sh" >&2; exit 1; }
for go_module in $go_modules; do
  grep -Eq "^[[:space:]]*([^)]*\\|)?${go_module//\//\\/}/\*\.go[|)]" "$SELECTOR" || {
    echo "::error::the selector does not select the security family for $go_module's Go sources" >&2
    exit 1
  }
done
run_paths_case go_consumer_interop_harness pull_request refs/pull/131/head false \
  'go_consumer_interop go_support policy rust rust_pkg_codewire_server_core' \
  crates/codewire-server-core/tests/go_consumer_interop.rs
run_paths_case contract_go_module pull_request refs/pull/132/head false \
  'go_support go_tailnet policy security security_go transport transport_derp_contract transport_pkg_codewire_derp' \
  tests/contract/go.mod tests/contract/go.sum
run_paths_case sdk_ts pull_request refs/pull/14/head false \
  'policy sdk_ts' libs/sdk-ts/src/index.ts
run_paths_case sdk_python pull_request refs/pull/15/head false \
  'policy sdk_python' libs/sdk-python/codewire/client.py
run_paths_case sdk_python_runner pull_request refs/pull/151/head false \
  'policy sdk_python security security_js' \
  scripts/runtime/dev/run-sdk-python-e2e.sh \
  scripts/runtime/tests/test-run-sdk-python-e2e.sh
run_paths_case sdk_ts_runner pull_request refs/pull/1511/head false \
  'policy sdk_ts security security_js' \
  scripts/runtime/dev/run-sdk-ts-e2e.sh \
  scripts/runtime/tests/test-run-sdk-ts-e2e.sh
# The Rust SDK has no family of its own; its Dev runner is tested with the
# other Dev smoke runners.
run_paths_case sdk_rust_runner pull_request refs/pull/3511/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/run-sdk-rust-e2e.sh \
  scripts/runtime/tests/test-run-sdk-rust-e2e.sh
# So is the Go SDK's (#5109).
run_paths_case sdk_go_runner pull_request refs/pull/5109/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/run-sdk-go-e2e.sh \
  scripts/runtime/tests/test-run-sdk-go-e2e.sh
run_paths_case retired_sdk_examples pull_request refs/pull/1512/head false \
  'policy' \
  libs/sdk-examples/run-claude/README.md \
  libs/sdk-examples/run-claude/go/main.go \
  libs/sdk-examples/run-claude/python/run_claude.py \
  libs/sdk-examples/run-claude/typescript/run_claude.ts
# The SDK examples (#5109) build with their SDK's family and are embedded in
# the Zola docs; a lockfile also runs the JavaScript supply-chain scan.
run_paths_case sdk_examples_go pull_request refs/pull/5109/head false \
  'docs go_consumer_interop go_support policy sdk_go' \
  libs/sdk-examples/quickstart/go/main.go \
  libs/sdk-examples/quickstart/go/go.mod \
  libs/sdk-examples/quickstart/go/go.sum \
  libs/sdk-examples/run-agent/go/main.go
run_paths_case sdk_examples_typescript pull_request refs/pull/5109/head false \
  'docs policy sdk_ts security security_js' \
  libs/sdk-examples/quickstart/typescript/quickstart.ts \
  libs/sdk-examples/quickstart/typescript/package.json \
  libs/sdk-examples/quickstart/typescript/package-lock.json \
  libs/sdk-examples/pi-durable/typescript/durable.ts \
  libs/sdk-examples/pi-durable/typescript/package-lock.json \
  libs/sdk-examples/run-agent/typescript/run_agent.ts
run_paths_case sdk_examples_python pull_request refs/pull/5109/head false \
  'docs policy sdk_python' libs/sdk-examples/quickstart/python/quickstart.py \
  libs/sdk-examples/run-agent/python/run_agent.py
run_paths_case sdk_examples_rust pull_request refs/pull/5109/head false \
  'docs policy rust rust_pkg_codewire' \
  crates/codewire/examples/quickstart.rs \
  crates/codewire/examples/run_agent.rs
run_paths_case sdk_examples_docs pull_request refs/pull/5109/head false \
  'docs policy' libs/sdk-examples/README.md libs/sdk-examples/quickstart/README.md \
  libs/sdk-examples/pi-durable/README.md libs/sdk-examples/run-agent/README.md
run_paths_case retired_cli_assets pull_request refs/pull/1513/head false \
  'policy security security_js' \
  apps/cli/.env.example \
  apps/cli/Caddyfile \
  apps/cli/Dockerfile \
  apps/cli/charts/codewire-mesh/templates/NOTES.txt \
  apps/cli/contrib/codex-turn-watch.sh \
  apps/cli/demo/Dockerfile \
  apps/cli/docker-compose.yml \
  apps/cli/docs/quickstart.md
run_paths_case cli_packaging pull_request refs/pull/1514/head false \
  'go_consumer_interop go_support policy release confidential_script_tests' \
  apps/cli/nfpm.yaml
# Removing the retired manual AUR/Homebrew packaging and the stray root file
# needs only Policy; the same paths reappearing are unclassified again.
run_paths_case retired_packaging_removal pull_request refs/pull/1514/head false \
  'policy' \
  aur/PKGBUILD \
  aur/TODO.md \
  apps/cli/aur/PKGBUILD \
  apps/cli/scripts/update-homebrew-formula.sh \
  .schema-reset-write-test \
  deploy/cwpreview-ingress.yaml
retired_root="$TMP/retired-packaging.repo"
for retired in aur/PKGBUILD apps/cli/aur/PKGBUILD .schema-reset-write-test; do
  [ ! -e "$ROOT/$retired" ] || {
    echo "retired path exists in the checkout: $retired" >&2; exit 1
  }
  mkdir -p "$retired_root/$(dirname "$retired")"
  : > "$retired_root/$retired"
  printf '%s\n' "$retired" > "$TMP/retired-packaging.paths"
  retired_output="$(cd "$retired_root" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
    GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/1514/head \
    KIND_E2E_OPT_IN=false "$SELECTOR" "$TMP/retired-packaging.paths" 2>/dev/null)"
  [[ "$retired_output" == *'classification=unclassified'* \
      && "$retired_output" == *'required_local_mode=full'* ]] || {
    echo "a reappearing retired path was classified: $retired" >&2; exit 1
  }
done
run_paths_case cli_deploy_assets pull_request refs/pull/1515/head false \
  'deploy policy' \
  apps/cli/charts/codewire-mesh/values.yaml \
  apps/cli/k8s/demo-site/deployment.yaml
run_paths_case runtime_dev_tooling pull_request refs/pull/1516/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/measure-credential-proxy-latency.sh \
  scripts/runtime/dev/smoke-dev.sh
run_paths_case runtime_docker_store_journey pull_request refs/pull/3960/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/docker-store-journey.sh \
  scripts/runtime/tests/test-docker-store-journey.sh
run_paths_case runtime_dind_storage_probe pull_request refs/pull/3960/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/smoke-dev-dind-storage.sh \
  scripts/runtime/dev/docker-store-guest.sh \
  scripts/runtime/tests/test-dind-storage-probe.sh
# The Dev acceptance wrapper and the transport matrix are tested in the Dev
# smoke script family (codewire#3827).
run_paths_case runtime_transport_smokes pull_request refs/pull/3827/head false \
  'confidential_script_tests dev_smoke_script_tests go_consumer_interop go_support policy release security security_js' \
  scripts/ci/verify/runtime-dev-smoke.sh \
  scripts/runtime/dev/smoke-dev-transport-matrix.sh \
  scripts/runtime/dev/smoke-dev-candidate.sh \
  scripts/runtime/tests/test-smoke-dev-transport-matrix.sh
# The continuity Sandbox's ensure and check scripts run inside Dev acceptance (#6095).
run_paths_case runtime_continuity_sandbox pull_request refs/pull/6095/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/ensure-continuity-sandbox.sh \
  scripts/runtime/tests/test-ensure-continuity-sandbox.sh \
  scripts/runtime/dev/check-pod-continuity.sh \
  scripts/runtime/tests/test-check-pod-continuity.sh
run_paths_case runtime_dev_proofs pull_request refs/pull/2411/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/prove-dev-workspace-binding.sh \
  scripts/runtime/dev/prove-dev-warm-pools.sh \
  scripts/runtime/tests/test-workspace-binding-proof.sh \
  scripts/runtime/tests/test-warm-pool-proof.sh \
  scripts/runtime/dev/prove-dev-vm-death-recovery.sh \
  scripts/runtime/tests/test-vm-death-recovery-proof.sh \
  scripts/runtime/dev/load-dev-sandbox-capacity.sh \
  scripts/runtime/tests/test-sandbox-capacity-load.sh \
  scripts/runtime/agent-sandbox/drop-crd-conversion.sh \
  scripts/runtime/tests/test-drop-crd-conversion.sh
run_paths_case runtime_dev_auth pull_request refs/pull/1517/head false \
  'policy dev_smoke_script_tests security security_dev_smoke_auth security_js' \
  scripts/runtime/dev/provision-dev-smoke-user.sh \
  scripts/runtime/dev/with-dev-smoke-auth.sh \
  scripts/runtime/tests/test-with-dev-smoke-auth.sh
run_paths_case runtime_dev_invitee pull_request refs/pull/1520/head false \
  'policy dev_smoke_script_tests security security_dev_smoke_auth security_js' \
  scripts/runtime/dev/provision-dev-invitee-user.sh \
  scripts/runtime/dev/invitations-journey.sh \
  scripts/runtime/tests/test-provision-dev-invitee-user.sh
run_paths_case runtime_dev_personal_walk pull_request refs/pull/6074/head false \
  'policy dev_smoke_script_tests security security_dev_smoke_auth security_js' \
  scripts/runtime/dev/provision-dev-personal-walk-user.sh \
  scripts/runtime/dev/with-dev-personal-walk.sh \
  scripts/runtime/dev/personal-credentials-walk.sh \
  scripts/runtime/tests/test-provision-dev-personal-walk-user.sh \
  scripts/runtime/tests/test-with-dev-personal-walk.sh \
  scripts/runtime/tests/test-personal-credentials-walk.sh
# The walk alone handles no secret, so it is not a smoke-auth change.
run_paths_case runtime_dev_personal_walk_only pull_request refs/pull/6074/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/personal-credentials-walk.sh \
  scripts/runtime/tests/test-personal-credentials-walk.sh
# The gate handles no secret either: it runs under a sign-in it is given.
run_paths_case runtime_dev_interception_gate pull_request refs/pull/6302/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/hosted-interception-gate.sh \
  scripts/runtime/tests/test-hosted-interception-gate.sh
# The hosted front-door walk runs under a sign-in it is given, too.
run_paths_case runtime_dev_interception_walk pull_request refs/pull/6349/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/hosted-interception-walk.sh \
  scripts/runtime/tests/test-hosted-interception-walk.sh
run_paths_case runtime_dev_interception_sleep_walk pull_request refs/pull/8014/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/hosted-interception-sleep-walk.sh \
  scripts/runtime/tests/test-hosted-interception-sleep-walk.sh
# A walk organization's bounded credit reads and writes no secret either.
run_paths_case runtime_dev_walk_org_credit pull_request refs/pull/3586/head false \
  'policy dev_smoke_script_tests security security_js' \
  scripts/runtime/dev/grant-dev-walk-org-credit.sh \
  scripts/runtime/tests/test-grant-dev-walk-org-credit.sh
run_paths_case runtime_dev_scratch_account pull_request refs/pull/4541/head false \
  'policy dev_smoke_script_tests security security_dev_smoke_auth security_js' \
  scripts/runtime/dev/provision-dev-scratch-account.sh \
  scripts/runtime/tests/test-provision-dev-scratch-account.sh
run_paths_case runtime_prod_auth pull_request refs/pull/1519/head false \
  'policy dev_smoke_script_tests security security_dev_smoke_auth security_js' \
  scripts/runtime/prod/provision-prod-smoke-user.sh \
  scripts/runtime/prod/with-prod-smoke-auth.sh \
  scripts/runtime/tests/test-provision-prod-smoke-user.sh \
  scripts/runtime/tests/test-with-prod-smoke-auth.sh
run_paths_case confidential_script_tests pull_request refs/pull/1518/head false \
  'policy confidential_script_tests security security_js' \
  scripts/runtime/confidential/resolve-coco-support-lock.sh \
  scripts/runtime/tests/test-resolve-coco-support-lock.sh
run_paths_case runtime_confidential_binding_proof pull_request refs/pull/1519/head false \
  'policy confidential_script_tests security security_js' \
  scripts/runtime/confidential/prove-dev-confidential-binding.sh \
  scripts/runtime/tests/test-confidential-binding-proof.sh
# The proof's contract test alone still runs its own capability.
run_paths_case runtime_confidential_binding_proof_test pull_request refs/pull/1519/head false \
  'policy confidential_script_tests security security_js' \
  scripts/runtime/tests/test-confidential-binding-proof.sh
run_paths_case makefile_only pull_request refs/pull/152/head false \
  'policy security security_js web' Makefile
run_paths_case buildx_two_file_replay pull_request refs/pull/1520/head false \
  'confidential_script_tests deploy go_consumer_interop go_support policy release security security_js web' \
  Makefile scripts/checks/security/audit-runtime-images.sh
[ ! -e "$ROOT/.gitea/workflows/desktop-package.yaml" ] || {
  echo 'standalone desktop package workflow still exists' >&2
  exit 1
}
if grep -qF '  pull_request:' "$CLI_RELEASE_WORKFLOW" \
    || grep -qF '  package-dry-run:' "$CLI_RELEASE_WORKFLOW" \
    || grep -qF "    tags: ['v*']" "$CLI_RELEASE_WORKFLOW"; then
  echo 'CLI release workflow still exposes candidate- or tag-owned execution' >&2
  exit 1
fi
[ ! -e "$ROOT/.gitea/workflows/workspace-image-verify.yaml" ] || {
  echo 'standalone workspace image workflow still exists' >&2
  exit 1
}
run_paths_case cli_makefile pull_request refs/pull/1521/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin' \
  apps/cli/Makefile
run_paths_case cli_host_journey pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' \
  scripts/dev/test-cli-host.py
# #3959: this synthetic guided-launch host journey and its exact dependencies
# select the existing CLI host gates, never all platform verification.
for guided_input in scripts/dev/test-cli-guided-launch.py scripts/dev/requirements-cli-guided-launch.txt; do
  run_paths_case "cli_guided_${guided_input//\//_}" pull_request refs/pull/3959/head false \
    'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' "$guided_input"
done
run_paths_case source_approval_policy pull_request refs/pull/2255/head false \
  'policy' .supplychain/source-policy.json
run_paths_case image_vulnerability_exceptions pull_request refs/pull/5402/head false \
  'policy' .supplychain/image-vulnerability-exceptions.json
run_paths_case install_image_scan_tools pull_request refs/pull/5402/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/images/install-image-scan-tools.sh scripts/ci/tests/test-install-image-scan-tools.sh
for host_input in scripts/dev/test-cli-host-managed.py scripts/ci/tests/test-cli-host-managed.py scripts/dev/fixtures/host-member-managed-assets.py; do
  run_paths_case "host_managed_${host_input//\//_}" pull_request refs/pull/2255/head false \
    'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' "$host_input"
done
run_paths_case host_managed_and_source_policy pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' \
  .supplychain/source-policy.json scripts/dev/test-cli-host-managed.py \
  scripts/ci/tests/test-cli-host-managed.py
# Nearby unrecognized files retain conservative fallback; do not broaden
# either the protected source-policy name or the exact harness path cases.
neighbor_root="$TMP/host-neighbors.repo"
for neighbor in .supplychain/source-policy-unlisted.json \
    scripts/dev/test-cli-host-managed-unlisted.py scripts/ci/tests/test-cli-host-managed-unlisted.py \
    scripts/dev/fixtures/host-member-managed-assets-unlisted.py \
    scripts/dev/test-cli-guided-launch-unlisted.py \
    scripts/dev/requirements-cli-guided-launch-unlisted.txt; do
  [ ! -e "$ROOT/$neighbor" ] || {
    echo "classification neighbor exists in the checkout: $neighbor" >&2; exit 1
  }
  mkdir -p "$neighbor_root/$(dirname "$neighbor")"
  printf '%s\n' '# classifier fixture, never executed' > "$neighbor_root/$neighbor"
  printf '%s\n' "$neighbor" > "$TMP/host-neighbor.paths"
  neighbor_output="$(cd "$neighbor_root" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
    GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/2255/head \
    KIND_E2E_OPT_IN=false "$SELECTOR" "$TMP/host-neighbor.paths" 2>/dev/null)"
  [[ "$neighbor_output" == *'classification=unclassified'* \
      && "$neighbor_output" == *'required_local_mode=full'* ]] || {
    echo "classification neighbor lost conservative fallback: $neighbor" >&2; exit 1
  }
done
run_paths_case cli_host_update_journey pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' \
  scripts/dev/test-cli-update.py
run_paths_case cli_host_update_port_regression pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' \
  scripts/ci/tests/test-cli-update-mesh-endpoints.py
run_paths_case cli_release_dir_producer_fixture pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' \
  scripts/ci/tests/test-build-cw-release-dir.py
run_paths_case cli_agent_peer_fixture pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' \
  scripts/dev/fixtures/agent-peer.py
run_paths_case cli_native_managed_startup pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' \
  scripts/dev/test-native-managed-startup.py
run_paths_case cli_native_managed_journey pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js transport transport_pkg_codewire_local_vmm' \
  scripts/dev/test-cli-native-managed.py
run_paths_case cli_native_update_journey pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js transport transport_pkg_codewire_local_vmm' \
  scripts/dev/test-cli-native-update.py
run_paths_case cli_native_socket_dir_helper pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js transport transport_pkg_codewire_local_vmm' \
  scripts/dev/native_socket_dir.py
run_paths_case cli_native_update_entrypoint_regression pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js transport transport_pkg_codewire_local_vmm' \
  scripts/ci/tests/test-native-managed-update-entrypoint.py
run_paths_case cli_native_managed_artifact pull_request refs/pull/2255/head false \
  'go_consumer_interop go_support policy release confidential_script_tests rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js transport transport_pkg_codewire_local_vmm' \
  scripts/dev/build-native-managed-agent.py
# Release delivery sources and their proofs were unclassified (all product
# verification) or missed the release suite; each now selects it.
run_paths_case cw_release_delivery_core pull_request refs/pull/2255/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/release/cw_release.py scripts/ci/release/cw_release_r2.py
run_paths_case cw_release_delivery_shell pull_request refs/pull/2255/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/release/sign-cw-release.sh \
  scripts/ci/setup/fetch-openbao-releases-r2-credentials.sh \
  scripts/ci/tests/test-fetch-openbao-releases-r2-credentials.sh \
  scripts/ci/setup/fetch-openbao-release-pin-bot-token.sh \
  scripts/ci/tests/test-fetch-openbao-release-pin-bot-token.sh \
  scripts/ci/release/propose-nix-release-pin.sh scripts/ci/tests/test-propose-nix-release-pin.sh \
  scripts/ci/release/dispatch-homebrew-tap.sh scripts/ci/tests/test-dispatch-homebrew-tap.sh \
  scripts/ci/setup/fetch-openbao-release-signing-key.sh \
  scripts/ci/tests/test-fetch-openbao-release-signing-key.sh \
  scripts/ci/release/sign-macos-cw.sh scripts/ci/setup/fetch-openbao-macos-signing.sh \
  scripts/ci/tests/test-fetch-openbao-macos-signing.sh scripts/ci/tests/test-sign-macos-cw.sh \
  scripts/ci/release/sign-macos-helper.sh scripts/ci/release/macos-signing.sh \
  scripts/ci/tests/test-sign-macos-helper.sh scripts/ci/tests/fixtures/rcodesign-stand-in.sh
run_paths_case cw_release_delivery_tests pull_request refs/pull/2255/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/tests/cw_release_fixtures.py scripts/ci/tests/test-cli-release-workflow.py \
  scripts/ci/tests/test-cw-release-delivery.py scripts/ci/tests/test-cw-release-r2.py \
  scripts/ci/release/nix_release_pin.py scripts/ci/tests/test-nix-release-pin.py \
  scripts/ci/tests/test-package-cw-release.py scripts/ci/release/local_runtime_parts.py \
  scripts/ci/release/local_runtime_sources.py scripts/ci/release/local-runtime-sources.json \
  scripts/ci/release/build-runtime-kernel.sh scripts/ci/tests/test-local-runtime-parts.py \
  scripts/ci/release/build-local-runtime.sh scripts/ci/release/build-runtime-guest-root.sh \
  scripts/ci/release/runtime-container.sh scripts/ci/release/dry-run-superseded.sh \
  scripts/ci/tests/test-dry-run-superseded.sh scripts/ci/release/build-runtime-cw.sh \
  scripts/ci/release/kernel_builder_mirror.py scripts/ci/tests/test-kernel-builder-mirror.py \
  scripts/ci/release/collect-kernel-builder-packages.sh
# The published workspace pin alone is the workspace-pin change class
# (owner, 2026-10-24): Policy's pin check proves the file is the generator's
# exact output, so no consumer compiles it again and its artifact facts build
# nothing; the CI-script tests that read it still run. With any other path it
# selects every consumer that compiles it, as before. Its tool and
# post-publish proposal select the release proofs that run them.
run_paths_case workspace_image_pin pull_request refs/pull/2255/head false \
  'policy change_class_workspace_pin' \
  crates/codewire-workspace-image/src/pin.rs
run_paths_case workspace_image_pin_with_bundle pull_request refs/pull/5425/head false \
  'policy change_class_workspace_pin' \
  crates/codewire-workspace-image/src/pin.rs crates/codewire-workspace-image/pin.sigstore.json
run_paths_case workspace_image_pin_push push refs/heads/main false \
  'policy change_class_workspace_pin' \
  crates/codewire-workspace-image/src/pin.rs
run_paths_case workspace_image_pin_with_source pull_request refs/pull/2255/head false \
  'policy rust rust_pkg_codewire_cli rust_pkg_codewire_dashboard_core rust_pkg_codewire_dashboard_web rust_pkg_codewire_orchestration rust_pkg_codewire_orchestration_core rust_pkg_codewire_orchestration_worker rust_pkg_codewire_server_core rust_pkg_codewire_workspace_image' \
  crates/codewire-workspace-image/src/pin.rs crates/codewire-workspace-image/src/lib.rs
# The workspace image's agent manifest and lockfile alone are the
# workspace-agents-lock class: the workspace agents check installs the
# lockfile and starts each agent. Any other path makes the change general.
run_paths_case workspace_agents_lock pull_request refs/pull/3274/head false \
  'policy workspace_agents transport transport_pkg_codewire_daemon' \
  images/workspace/agents/package.json images/workspace/agents/package-lock.json
run_paths_case workspace_agents_lockfile_only pull_request refs/pull/3274/head false \
  'policy workspace_agents' \
  images/workspace/agents/package-lock.json
# The check's own inputs select it in a general change too: the agent
# manifest and lockfile, the login files recorded for the pinned agents, the
# check and the Claude Code run inside it (#3999). A pin moved together with
# its recorded version is not the lockfile-only class, and is the change the
# check exists for.
run_paths_case workspace_agents_with_license pull_request refs/pull/3274/head false \
  'confidential_script_tests go_consumer_interop go_support policy release workspace_agents transport transport_pkg_codewire_daemon' \
  images/workspace/agents/package.json images/workspace/agents/LICENSE
run_paths_case workspace_agents_lockfile_with_docs pull_request refs/pull/3274/head false \
  'confidential_script_tests go_consumer_interop go_support policy release workspace_agents' \
  images/workspace/agents/package-lock.json docs/dev/AGENT-WORKFLOW.md
run_paths_case workspace_agents_pin_with_recorded_version pull_request refs/pull/3274/head false \
  'confidential_script_tests go_consumer_interop go_support policy rust rust_pkg_codewire_credential_broker transport transport_pkg_codewire_daemon transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe release workspace_agents' \
  images/workspace/agents/package.json images/workspace/agents/package-lock.json \
  crates/codewire-daemon/fixtures/agent-formats/manifest.json
run_paths_case workspace_agents_recorded_login_file pull_request refs/pull/3274/head false \
  'policy rust rust_pkg_codewire_credential_broker transport transport_pkg_codewire_daemon transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe workspace_agents' \
  crates/codewire-daemon/fixtures/agent-formats/claude-code.credentials.json
run_paths_case workspace_agents_check_script pull_request refs/pull/3274/head false \
  'policy security security_js workspace_agents' \
  scripts/ci/verify/workspace-agents.sh
run_paths_case workspace_agents_claude_login_run pull_request refs/pull/3274/head false \
  'policy security security_js workspace_agents' \
  scripts/ci/verify/claude-login-compat.py
run_paths_case workspace_agents_codex_login_run pull_request refs/pull/3274/head false \
  'policy security security_js workspace_agents' \
  scripts/ci/verify/codex-login-compat.py
# The Codex token endpoint's fixtures, which the run and the broker's tests
# read.
run_paths_case workspace_agents_codex_token_fixtures pull_request refs/pull/3274/head false \
  'database policy rust rust_pkg_codewire_access rust_pkg_codewire_credential_broker rust_pkg_codewire_platform_credentials workspace_agents' \
  crates/codewire-access/tests/fixtures/codex-oauth-token/refresh-request.json
# The fixture that states the placeholder's shape, which the run makes its
# placeholders from.
run_paths_case workspace_agents_placeholder_shape pull_request refs/pull/3274/head false \
  'database policy rust rust_pkg_codewire_access rust_pkg_codewire_credential_broker rust_pkg_codewire_platform_credentials workspace_agents' \
  crates/codewire-access/tests/fixtures/claude-oauth-token/refresh-response.json
run_paths_case workspace_agents_placeholder_shapes_map pull_request refs/pull/3274/head false \
  'database policy rust rust_pkg_codewire_access rust_pkg_codewire_credential_broker rust_pkg_codewire_platform_credentials workspace_agents' \
  crates/codewire-access/tests/fixtures/claude-oauth-token/placeholder-shapes.json
# Its neighbours do not: the agents' licence file, and the daemon code that
# writes the login files, whose own tests hold them to the recorded formats.
run_paths_case workspace_agents_not_for_the_license pull_request refs/pull/3274/head false \
  'policy' \
  images/workspace/agents/LICENSE
run_paths_case workspace_agents_not_for_the_login_writer pull_request refs/pull/3274/head false \
  'policy rust rust_pkg_codewire_credential_broker transport transport_pkg_codewire_daemon transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  crates/codewire-daemon/src/claude_home/login.rs
run_paths_case workspace_image_pin_tool pull_request refs/pull/2255/head false \
  'deploy go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/images/workspace-image-pin.py
run_paths_case workspace_image_pin_proposal pull_request refs/pull/2255/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/images/propose-workspace-image-pin.sh \
  scripts/ci/tests/test-propose-workspace-image-pin.sh \
  scripts/ci/images/propose-egress-image-pin.sh \
  scripts/ci/images/egress-image-pin.py \
  scripts/ci/tests/test-propose-egress-image-pin.sh \
  scripts/ci/tests/test-egress-image-pin-verify.sh \
  scripts/ci/images/propose-metal-worker-image-pin.sh \
  scripts/ci/images/metal-worker-image-pin.py \
  scripts/ci/tests/test-propose-metal-worker-image-pin.sh \
  scripts/ci/tests/test-metal-worker-image-pin-verify.sh \
  scripts/ci/images/propose-pod-runtime-image-pin.sh \
  scripts/ci/tests/test-propose-pod-runtime-image-pin.sh \
  scripts/ci/setup/fetch-openbao-workspace-pin-bot-token.sh \
  scripts/ci/tests/test-fetch-openbao-workspace-pin-bot-token.sh
# The owner-dispatched SDK releases select the release proofs (#3512); each
# SDK's packager is proven by that SDK's own family.
run_paths_case sdk_release_workflows pull_request refs/pull/3512/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js' \
  .github/workflows/sdk-release.yml scripts/ci/tests/test-sdk-release-workflow.py
run_paths_case scorecard_workflow pull_request refs/pull/3512/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js' \
  .github/workflows/scorecard.yml scripts/ci/tests/test-scorecard-workflow.py
run_paths_case fuzz_workflow pull_request refs/pull/3512/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js' \
  .github/workflows/fuzz.yml scripts/ci/tests/test-fuzz-workflow.py \
  fuzz/Cargo.toml fuzz/.gitignore fuzz/fuzz_targets/disco_message.rs
run_paths_case codeql_workflow pull_request refs/pull/3512/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js' \
  .github/workflows/codeql.yml scripts/ci/tests/test-codeql-workflow.py
run_paths_case nix_flake_workflow pull_request refs/pull/5399/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js' \
  .github/workflows/nix-flake.yml scripts/ci/tests/test-nix-flake-workflow.py
# The Nix release pin alone is the nix-release-pin change class (#6990):
# protected-base source-approval.yml verifies nix/release.json against the
# GPG-signed nix/SHA256SUMS(.asc), so CI runs Policy alone instead of falling
# through to unclassified all-product verification. Mixing with flake.nix runs
# the release proofs without becoming unclassified.
run_paths_case nix_release_pin pull_request refs/pull/6985/head false \
  'policy' \
  nix/release.json nix/SHA256SUMS nix/SHA256SUMS.asc
run_paths_case nix_release_pin_push push refs/heads/main false \
  'policy' \
  nix/release.json nix/SHA256SUMS nix/SHA256SUMS.asc
run_paths_case nix_flake_with_pin pull_request refs/pull/6985/head false \
  'ci_script_tests confidential_script_tests go_consumer_interop go_support policy release security security_js' \
  nix/release.json flake.nix flake.lock
# The cw-egress digest bump alone is the egress-pin change class (#6990):
# Policy (egress-manifests) and Deploy (Kustomize rendering) cover it without
# Go/release/JS suites; mixing with another manifest falls back to general.
run_paths_case egress_pin pull_request refs/pull/6981/head false \
  'deploy policy' \
  deployments/k8s/egress/kustomization.yaml
run_paths_case egress_pin_with_manifest pull_request refs/pull/6981/head false \
  'ci_script_tests confidential_script_tests deploy go_consumer_interop go_support policy release security security_idp_kek security_js' \
  deployments/k8s/egress/kustomization.yaml deployments/k8s/egress/network-policy.yaml
# The cw-metal-worker digest bump alone is the metal-worker-pin change class
# (#8109): Policy and Deploy cover it without Go/release/JS suites; mixing with
# another manifest falls back to general.
run_paths_case metal_worker_pin pull_request refs/pull/8109/head false \
  'deploy policy' \
  deployments/k8s/metal-worker/kustomization.yaml
run_paths_case metal_worker_pin_with_manifest pull_request refs/pull/8109/head false \
  'ci_script_tests confidential_script_tests deploy go_consumer_interop go_support policy release security security_idp_kek security_js' \
  deployments/k8s/metal-worker/kustomization.yaml deployments/k8s/metal-worker/network-policy.yaml
# Removing the token-based releases needs only the release proofs (#3512).
run_paths_case retired_sdk_token_releases pull_request refs/pull/3512/head false \
  'confidential_script_tests go_consumer_interop go_support policy release security security_js' \
  .gitea/workflows/sdk-release-npm.yaml .gitea/workflows/sdk-release-pypi.yaml
run_paths_case sdk_ts_packager pull_request refs/pull/3512/head false \
  'policy sdk_ts security security_js' \
  scripts/ci/release/package-sdk-ts.sh
run_paths_case sdk_python_packager pull_request refs/pull/3512/head false \
  'policy sdk_python security security_js' \
  scripts/ci/release/package-sdk-python.sh
run_paths_case sdk_rust_packager pull_request refs/pull/3511/head false \
  'policy rust rust_pkg_codewire rust_pkg_codewire_proto security security_js' \
  scripts/ci/release/package-sdk-rust.sh
run_paths_case sdk_rust_packager_test pull_request refs/pull/3511/head false \
  'policy rust rust_pkg_codewire rust_pkg_codewire_proto security security_js' \
  scripts/ci/tests/test-package-sdk-rust.sh
# The per-platform support build selects the release proofs, like the build helper.
run_paths_case support_pair_platform_build pull_request refs/pull/2255/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/images/build-support-platform.sh scripts/ci/setup/fetch-openbao-arm64-buildkit-client.sh \
  scripts/ci/tests/test-fetch-openbao-arm64-buildkit-client.sh
# The exact-image contract runner gates support publication like the build.
run_paths_case workspace_contract_on_image pull_request refs/pull/2892/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js' \
  scripts/ci/images/run-workspace-contract-on-image.sh scripts/ci/tests/test-run-workspace-contract-on-image.sh
run_paths_case cw_runtime_image_tool pull_request refs/pull/2255/head false \
  'go_consumer_interop go_support policy release confidential_script_tests security security_js transport transport_pkg_codewire_local_vmm' \
  scripts/dev/cw-runtime-image.py scripts/dev/test-cw-runtime-image.py
run_paths_case cw_host_build_tool pull_request refs/pull/2255/head false \
  'go_consumer_interop go_support policy release confidential_script_tests rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' \
  scripts/dev/build-cw.py
run_paths_case cw_build_record_producer pull_request refs/pull/2255/head false \
  'ci_script_tests confidential_script_tests go_consumer_interop go_support policy release rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin security security_js' \
  crates/codewire-cli-bin/build.rs crates/codewire-cli/src/build_record.rs
run_paths_case edge_harness pull_request refs/pull/153/head false \
  'policy security security_js' scripts/ci/verify/kind-e2e.sh
run_paths_case edge_host_runtime pull_request refs/pull/1529/head true \
  'edge_kind kind policy security security_js web' scripts/ci/verify/kind-host-runtime.sh
run_paths_case edge_browser_runtime pull_request refs/pull/1530/head true \
  'edge_kind kind policy security security_js web' scripts/ci/verify/playwright-browser-runtime.sh
run_paths_case pinned_browser_installer pull_request refs/pull/1531/head true \
  'edge_kind kind policy security security_js web' scripts/ci/install-pinned-playwright-chromium.sh
run_paths_case mixed_sdk_and_runtime pull_request refs/pull/154/head false \
  'policy rust rust_pkg_codewire_server_core sdk_python service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
  libs/sdk-python/codewire/client.py crates/codewire-server-core/src/lib.rs
run_paths_case edge_without_kind pull_request refs/pull/16/head false \
  'policy' Caddyfile
run_paths_case edge_with_kind pull_request refs/pull/17/head true \
  'edge_kind kind policy' Caddyfile
run_paths_case temporal_installer_without_kind pull_request refs/pull/171/head false \
  'policy security security_js' scripts/dev/kind/install-temporal.sh scripts/ci/tests/test-install-temporal.sh
run_paths_case temporal_installer_with_kind pull_request refs/pull/172/head true \
  'edge_kind kind policy security security_js' scripts/dev/kind/install-temporal.sh scripts/ci/tests/test-install-temporal.sh
run_paths_case ws17_wi_c3 pull_request refs/pull/173/head false \
  'confidential_script_tests dev_smoke_script_tests docs go_consumer_interop go_support policy release rust rust_pkg_codewire_cli rust_pkg_codewire_cli_bin rust_pkg_codewire_dashboard_core rust_pkg_codewire_dashboard_web rust_pkg_codewire_desktop rust_pkg_codewire_orchestration_worker sdk_go sdk_python sdk_ts security security_go security_js service_integration service_orchestration service_temporal web' \
  CONTRIBUTING.md \
  README.md \
  apps/cli/.env.example \
  apps/cli/.gitignore \
  apps/cli/Caddyfile \
  apps/cli/Dockerfile \
  apps/cli/Makefile \
  apps/cli/README.md \
  apps/cli/charts/codewire-mesh/templates/NOTES.txt \
  apps/cli/codewire.yaml \
  apps/cli/contrib/codex-turn-watch.sh \
  apps/cli/contrib/protocol-watch.py \
  apps/cli/contrib/protocols/codex.json \
  apps/cli/demo/Dockerfile \
  apps/cli/demo/Makefile \
  apps/cli/demo/bashrc \
  apps/cli/demo/showcase.sh \
  apps/cli/demo/site/Dockerfile \
  apps/cli/demo/site/index.html \
  apps/cli/demo/tmux-claude-msg-inbox.sh \
  apps/cli/docker-compose.yml \
  apps/cli/docs/agent-to-agent.md \
  apps/cli/docs/codex-app-server.md \
  apps/cli/docs/llm-ux-notes.md \
  apps/cli/docs/llms-full.txt \
  apps/cli/docs/llms.txt \
  apps/cli/docs/local-json-schema.md \
  apps/cli/docs/mcp.md \
  apps/cli/docs/quickstart.md \
  apps/cli/docs/skills/cw-gateway.md \
  apps/cli/docs/skills/cw.md \
  apps/dashboard/src/routes/index.tsx \
  apps/docs/astro.config.mjs \
  apps/docs/src/content/docs/cli/configuration.mdx \
  apps/docs/src/content/docs/cli/mcp.mdx \
  apps/docs/src/content/docs/cli/mesh.mdx \
  apps/docs/src/content/docs/cli/messaging.mdx \
  apps/docs/src/content/docs/cli/orchestration.mdx \
  apps/docs/src/content/docs/cli/overview.mdx \
  apps/docs/src/content/docs/cli/platform.mdx \
  apps/docs/src/content/docs/cli/sessions.mdx \
  apps/docs/src/content/docs/reference/faq.mdx \
  crates/codewire-cli/src/access_cache.rs \
  crates/codewire-cli/src/commands/collaboration.rs \
  crates/codewire-cli/src/commands/core.rs \
  crates/codewire-cli/src/commands/environment.rs \
  crates/codewire-cli/src/commands/mesh_commands.rs \
  crates/codewire-cli/src/commands/mod.rs \
  crates/codewire-cli/src/commands/platform_commands.rs \
  crates/codewire-cli/src/commands/sessions.rs \
  crates/codewire-cli/src/commands/tests/collaboration.rs \
  crates/codewire-cli/src/commands/tests/core.rs \
  crates/codewire-cli/src/commands/tests/environment.rs \
  crates/codewire-cli/src/commands/tests/run.rs \
  crates/codewire-cli/src/commands/tests/sessions.rs \
  crates/codewire-cli/src/environment_client.rs \
  crates/codewire-cli/src/http_policy.rs \
  crates/codewire-cli/src/lib.rs \
  crates/codewire-cli/src/local_client.rs \
  crates/codewire-cli/src/local_node.rs \
  crates/codewire-cli/src/local_session.rs \
  crates/codewire-cli/src/mcp.rs \
  crates/codewire-cli/src/mesh.rs \
  crates/codewire-cli/src/node_tailnet.rs \
  crates/codewire-cli/src/peer_server.rs \
  crates/codewire-cli/src/platform_run.rs \
  crates/codewire-cli/src/presentation.rs \
  crates/codewire-cli/src/protocol.rs \
  crates/codewire-cli/src/remote_session.rs \
  crates/codewire-cli/src/terminal_attach.rs \
  crates/codewire-desktop/src/pane_tree.rs \
  crates/codewire-desktop/src/terminal/view.rs \
  crates/codewire-orchestration-worker/src/worker/setup.rs \
  docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md \
  docs/dev/CODEWIRE-MESH-MIGRATION.md \
  docs/dev/DERP-STUN.md \
  docs/dev/KIND-E2E.md \
  docs/dev/LOCAL-DEV.md \
  libs/sdk-go/local.go \
  libs/sdk-go/local_files.go \
  libs/sdk-python/codewire/__init__.py \
  libs/sdk-python/codewire/local.py \
  libs/sdk-ts/src/index.ts \
  libs/sdk-ts/src/local.ts \
  scripts/ci/tests/test-retired-local-sdk-contract.sh \
  scripts/ci/verify/smoke-prod.sh \
  scripts/runtime/dev/measure-credential-proxy-latency.sh \
  scripts/runtime/dev/smoke-dev.sh
run_paths_case tag push refs/tags/v1.2.3 false \
  'deploy go_consumer_interop go_support release confidential_script_tests' docs/tag-path-is-ignored.md

all_product='ci_script_tests ci_plan_tests repo_check_self_tests kind_tools contracts contracts_proto database deploy docs edge_kind go_consumer_interop go_support go_tailnet kind policy policy_shell release confidential_script_tests dev_smoke_script_tests rust rust_curated_locks rust_workspace sdk_go sdk_python sdk_ts security security_dev_smoke_auth security_go security_idp_kek security_js service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal static_guest_proof transport transport_derp_contract transport_pkg_codewire_coordinator transport_pkg_codewire_daemon transport_pkg_codewire_derp transport_pkg_codewire_local_vmm transport_pkg_codewire_mesh transport_pkg_codewire_netstack transport_pkg_codewire_tailnet transport_pkg_codewire_udp_relay transport_pkg_codewire_vmm_guest_probe web'
# A pull request without the Kind opt-in never selects Kind.
# An unclassified pull request selects all product verification but not the
# static guest's reproducibility proof: an unclassified path is never one of
# the guest's build inputs.
all_product_pr='ci_script_tests ci_plan_tests repo_check_self_tests contracts contracts_proto database deploy docs go_consumer_interop go_support go_tailnet policy policy_shell release confidential_script_tests dev_smoke_script_tests rust rust_curated_locks rust_workspace sdk_go sdk_python sdk_ts security security_dev_smoke_auth security_go security_idp_kek security_js service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal transport transport_derp_contract transport_pkg_codewire_coordinator transport_pkg_codewire_daemon transport_pkg_codewire_derp transport_pkg_codewire_local_vmm transport_pkg_codewire_mesh transport_pkg_codewire_netstack transport_pkg_codewire_tailnet transport_pkg_codewire_udp_relay transport_pkg_codewire_vmm_guest_probe web'
run_present_paths_case dashboard_watch pull_request refs/pull/2002/head false \
  "$policy security security_js" scripts/dev/dashboard-watch.py
run_present_paths_case macos_developer_loop pull_request refs/pull/2064/head false \
  "$policy security security_js" scripts/dev/macos-cli.py scripts/dev/test-macos-cli.py
# queue-pr.sh stays unclassified: only the release family runs
# test-check-mirror-content.sh, its one test (cw-security, #5664).
run_present_paths_case queue_pr_unclassified pull_request refs/pull/5664/head false \
  "$all_product_pr" scripts/dev/queue-pr.sh
run_present_paths_case queue_pr_packages pull_request refs/pull/5660/head false \
  "$policy confidential_script_tests go_consumer_interop go_support release security security_js" scripts/dev/queue_pr_packages.py scripts/dev/test-queue-pr-packages.py
run_present_paths_case macos_command_owner pull_request refs/pull/2064/head false \
  "$policy security security_js" scripts/dev/macos-command-owner.py
run_present_paths_case macos_formatter_developer_tool pull_request refs/pull/2064/head false \
  "$policy security security_js" scripts/dev/macos-ext4-tool.py scripts/dev/test-macos-ext4-tool.py
run_present_paths_case macos_git_developer_tool pull_request refs/pull/2064/head false \
  "$policy security security_js" scripts/dev/macos-git-tool.py scripts/dev/test-macos-git-tool.py
run_present_paths_case macos_local_runtime_installer pull_request refs/pull/2064/head false \
  "$policy security security_js web" Makefile scripts/dev/macos-local-runtime.py scripts/dev/test-macos-local-runtime.py
run_present_paths_case linux_local_runtime_packer pull_request refs/pull/2733/head false \
  "$policy security security_js" scripts/dev/linux-local-runtime.py scripts/dev/test-linux-local-runtime.py
run_present_paths_case macos_formatter_with_runtime_source pull_request refs/pull/2064/head false \
  'policy security security_js transport transport_pkg_codewire_local_vmm' \
  scripts/dev/macos-ext4-tool.py crates/codewire-local-vmm/src/lib.rs
run_present_paths_case macos_formatter_unknown pull_request refs/pull/2064/head false \
  "$all_product_pr" scripts/dev/macos-ext4-tool-future.py
# The --cli mode compile-checks the macOS cw in Rust checks when
# the cw package changes (#3119 A13); the script still selects the release group.
run_present_paths_case darwin_cross_check pull_request refs/pull/20655/head false \
  'go_consumer_interop go_support policy policy_shell release confidential_script_tests security security_js transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe' \
  scripts/ci/verify/check-darwin-cross.sh
run_present_paths_case darwin_cross_check_tests pull_request refs/pull/20656/head false \
  "$policy policy_shell security security_js" scripts/ci/tests/test-darwin-cross-check.sh
# The selection job runs the runner image contract on every run.
run_present_paths_case ci_runner_image_contract_tests pull_request refs/pull/20657/head false \
  "$policy policy_shell security security_js" scripts/ci/tests/test-ci-runner-image-contract.sh
run_present_paths_case darwin_cross_test_unknown pull_request refs/pull/20656/head false \
  "$all_product_pr" scripts/ci/tests/test-darwin-cross-check-future.sh
run_present_paths_case mesh_ingress_protocol_guard pull_request refs/pull/1902/head false \
  'deploy policy policy_shell security security_js' scripts/ci/tests/test-deploy-mesh-ingress-protocol.sh
run_present_paths_case mesh_ingress_protocol_unknown pull_request refs/pull/1902/head false \
  "$all_product_pr" scripts/ci/tests/test-mesh-ingress-protocol-future.sh
# Developer-only Apple silicon journeys start real VMs on a Mac and never run
# in CI; their source selects only policy, and an unknown sibling stays full.
run_present_paths_case macos_local_vm_journeys pull_request refs/pull/20660/head false \
  'policy security security_js' \
  scripts/dev/test-cli-local-vm-macos.py scripts/dev/test-cli-local-vm-docker-macos.py \
  scripts/dev/test-cli-local-vm-inputs-macos.py \
  scripts/dev/test-local-vm-hostile-guest-macos.py scripts/dev/hostile-guest-probe.py \
  scripts/dev/test-local-vm-hostile-guest.py scripts/dev/scan-process-memory.py
run_present_paths_case macos_local_vm_journey_unknown pull_request refs/pull/20661/head false \
  "$all_product_pr" scripts/dev/test-local-vm-future-macos.py
run_paths_case macos_workload_network_native pull_request refs/pull/20650/head true \
  'policy transport transport_pkg_codewire_local_vmm' \
  crates/codewire-local-vmm/macos-vz-runner/Sources/CodewireVZRunnerProtocol/WorkloadNetwork.swift \
  crates/codewire-local-vmm/macos-vz-runner/Sources/CodewireVZRunnerRuntime/WorkloadNetworkRuntime.swift \
  crates/codewire-local-vmm/macos-vz-runner/Sources/CodewireVZRunnerRuntime/WorkloadNetworkMachine.swift \
  crates/codewire-local-vmm/macos-vz-runner/Sources/CodewireVZRunnerRuntime/WorkloadNetworkLifecycle.swift \
  crates/codewire-local-vmm/macos-vz-runner/Sources/CodewireVZRunnerRuntime/WorkloadNetworkWire.swift \
  crates/codewire-local-vmm/macos-vz-runner/Tests/CodewireVZRunnerTests/WorkloadNetworkTests.swift
run_present_paths_case dashboard_watch_unlisted pull_request refs/pull/2003/head false \
  "$all_product_pr" scripts/dev/unlisted-dashboard-helper.py
if grep -Fq 'scripts/ci/cache/*.sh' "$SELECTOR"; then
  echo 'Rust cache policy must not admit future cache helpers by wildcard' >&2
  exit 1
fi
[ ! -e "$ROOT/scripts/ci/cache/unlisted-cache-helper.sh" ] \
  || { echo 'negative cache fixture path exists in the checkout' >&2; exit 1; }
negative_cache_root="$TMP/rust_cache_unlisted.repo"
mkdir -p "$negative_cache_root/scripts/ci/cache"
: > "$negative_cache_root/scripts/ci/cache/unlisted-cache-helper.sh"
SELECTOR_CASE_ROOT="$negative_cache_root" \
  run_paths_case rust_cache_unlisted pull_request refs/pull/201/head false "$all_product_pr" \
  scripts/ci/cache/unlisted-cache-helper.sh
run_present_paths_case kind_runtime_fixture_unknown pull_request refs/pull/1801/head false \
  "$all_product_pr" scripts/ci/tests/test-kind-cw-runtime-future.py
# A test no family lists reads apps/cli/install.sh in the reader fixture
# above; it is classified as an unknown test, never skipped.
SELECTOR_CASE_ROOT="$reader_root" \
  run_paths_case script_test_unlisted_reader pull_request refs/pull/1/head false \
  "$all_product_pr" apps/cli/install.sh
run_paths_case unknown pull_request refs/pull/18/head false "$all_product_pr" \
  unexplained/new-surface.txt

# The CI-script tests (#3119 A6) run for their own scripts, workflows and
# hooks and for the product files they read from the tree, the workspace
# manifests among them: the live-graph cases above read the crate graph from
# those (#3225), never from Cargo.lock. Any other path leaves only the
# always-on repository rules, and an unclassified one fails closed. Every
# policy selection says the omission is authoritative.
ci_script_tests_case() {
  local want="$1" path="$2" paths="$TMP/ci-script-tests.$BASHPID.paths" selection
  printf '%s\n' "$path" > "$paths"
  selection="$(selection_value "$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
    PATH="$EDGELESS_CARGO:$PATH" GITHUB_EVENT_NAME=pull_request \
    GITHUB_REF=refs/pull/3119/head KIND_E2E_OPT_IN=false "$SELECTOR" "$paths")")"
  [[ "$selection" == *'|policy|'* && "$selection" == *'|ci_script_tests_omittable|'* ]] || {
    echo "ci_script_tests_${path}: policy does not mark CI-script tests omittable: $selection" >&2
    exit 1
  }
  if [ "$want" = run ] && [[ "$selection" != *'|ci_script_tests|'* ]]; then
    echo "ci_script_tests: $path does not run the CI-script tests" >&2
    exit 1
  fi
  if [ "$want" = omit ] && [[ "$selection" == *'|ci_script_tests|'* ]]; then
    echo "ci_script_tests: $path runs the CI-script tests" >&2
    exit 1
  fi
}
for ci_script_path in \
    scripts/ci/select/emit-verification-matrices.sh \
    scripts/ci/tests/test-select-verification.sh \
    scripts/dev/preflight.sh \
    scripts/dev/test-macos-local-runtime.py \
    scripts/checks/repo_checks.py \
    .gitea/workflows/ci.yaml \
    .gitea/workflows/source-approval.yml \
    .githooks/pre-push \
    scripts/runtime/dev/preflight-openbao-native-secrets.sh \
    crates/codewire-local-vmm/macos-vz-runner/Tests/test_static_contract.py \
    Makefile \
    .gitleaks.toml \
    images/workspace/Dockerfile \
    deployments/docker/daemon.Dockerfile \
    crates/codewire-local-vmm/src/artifact.rs \
    crates/codewire-cw-release/src/local_runtime.rs \
    crates/codewire-workspace-image/src/pin.rs \
    Cargo.toml \
    crates/codewire-cli-bin/Cargo.toml \
    crates/codewire-platform-credentials/Cargo.toml \
    unexplained/new-surface.txt; do
  defer_check ci_script_tests_case run "$ci_script_path"
done
for product_path in \
    docs/dev/AGENT-WORKFLOW.md \
    crates/codewire-cli/src/main.rs \
    crates/codewire-local-vmm/src/lib.rs \
    crates/codewire-cw-release/src/lib.rs \
    crates/codewire-dashboard-web/templates/admin-accounts.html \
    deployments/k8s/coordinator/deployment.yaml \
    scripts/runtime/dev/smoke-dev-candidate.sh \
    Cargo.lock; do
  defer_check ci_script_tests_case omit "$product_path"
done

# The artifact planner's suite (#3119 L3) and the repository checks'
# self-tests (#3119 L1) run for their own inputs, on a pull request and on a
# push to main alike, and every policy selection says their omission is
# authoritative. Before this, the planner's suite ran with Deploy only, so a
# planner or Cargo manifest change never ran it.
policy_input_case() {
  local token="$1" want="$2" path="$3" paths="$TMP/policy-input.$BASHPID.paths" selection event ref
  printf '%s\n' "$path" > "$paths"
  for event in pull_request push; do
    ref=refs/pull/3119/head
    [ "$event" = pull_request ] || ref=refs/heads/main
    selection="$(selection_value "$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
      PATH="$EDGELESS_CARGO:$PATH" GITHUB_EVENT_NAME="$event" \
      GITHUB_REF="$ref" KIND_E2E_OPT_IN=false "$SELECTOR" "$paths")")"
    [[ "$selection" == *'|policy|'* && "$selection" == *"|${token}_omittable|"* ]] || {
      echo "${token}: a $event policy selection for $path does not mark it omittable: $selection" >&2
      exit 1
    }
    if [ "$want" = run ] && [[ "$selection" != *"|$token|"* ]]; then
      echo "${token}: $path does not select it on $event" >&2
      exit 1
    fi
    if [ "$want" = omit ] && [[ "$selection" == *"|$token|"* ]]; then
      echo "${token}: $path selects it on $event" >&2
      exit 1
    fi
  done
}
for planner_path in \
    scripts/ci/plan/planner.py \
    scripts/ci/plan/tests/test_decision_corpus.py \
    scripts/ci/plan/artifact-graph.json \
    scripts/ci/select/select-verification.sh \
    .gitea/workflows/deploy-dev.yaml \
    Cargo.toml \
    Cargo.lock \
    crates/codewire-desktop/Cargo.toml \
    crates/codewire-idp/Cargo.toml \
    rust-toolchain.toml \
    unexplained/new-surface.txt; do
  defer_check policy_input_case ci_plan_tests run "$planner_path"
done
for planner_free_path in \
    deployments/k8s/coordinator/deployment.yaml \
    crates/codewire-idp/src/lib.rs \
    scripts/ci/verify/check-shell-scripts.sh \
    docs/dev/AGENT-WORKFLOW.md; do
  defer_check policy_input_case ci_plan_tests omit "$planner_free_path"
done
# Every file the planner's graph names as trusted policy is a planner input.
while IFS= read -r planner_policy_file; do
  ci_plan_test_input "$planner_policy_file" || {
    echo "the planner's policy file $planner_policy_file does not select its suite" >&2
    exit 1
  }
done < <(python3 -c 'import json, sys; print("\n".join(json.load(open(sys.argv[1]))["policy_files"]))' \
  "$ROOT/scripts/ci/plan/artifact-graph.json")
for self_test_path in \
    scripts/checks/repo_checks.py \
    scripts/checks/repo_policy/permanent_raw.py \
    scripts/checks/repo_policy/material_cache.py \
    unexplained/new-surface.txt; do
  defer_check policy_input_case repo_check_self_tests run "$self_test_path"
done
for self_test_free_path in \
    crates/codewire-orchestration/src/lib.rs \
    scripts/ci/plan/planner.py \
    docs/dev/AGENT-WORKFLOW.md; do
  defer_check policy_input_case repo_check_self_tests omit "$self_test_free_path"
done

# The Kind tool tests (#3119 R8) run with Edge static verification only when
# a Kind tool or a product file they read changes. On a push to main, Edge
# runs for Kind-relevant paths; a pull request without ci-full selects neither.
kind_tools_case() {
  local want="$1" path="$2" paths="$TMP/kind-tools.$BASHPID.paths" selection
  printf '%s\n' "$path" > "$paths"
  selection="$(selection_value "$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
    PATH="$EDGELESS_CARGO:$PATH" GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main \
    "$SELECTOR" "$paths")")"
  [[ "$selection" == *'|edge_kind|'* && "$selection" == *'|kind_tools_omittable|'* ]] || {
    echo "kind_tools: $path does not run Edge with an authoritative Kind tool choice: $selection" >&2
    exit 1
  }
  if [ "$want" = run ] && [[ "$selection" != *'|kind_tools|'* ]]; then
    echo "kind_tools: $path does not run the Kind tool tests" >&2
    exit 1
  fi
  if [ "$want" = omit ] && [[ "$selection" == *'|kind_tools|'* ]]; then
    echo "kind_tools: $path runs the Kind tool tests" >&2
    exit 1
  fi
  selection="$(selection_value "$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
    PATH="$EDGELESS_CARGO:$PATH" GITHUB_EVENT_NAME=pull_request \
    GITHUB_REF=refs/pull/3119/head KIND_E2E_OPT_IN=false "$SELECTOR" "$paths")")"
  if [[ "$selection" == *'|kind_tools'* ]]; then
    echo "kind_tools: a pull request without Edge kept a Kind tool token for $path" >&2
    exit 1
  fi
}
for kind_tool_path in \
    scripts/ci/verify/kind-e2e.sh \
    tests/e2e/kind/kind-config.yaml \
    apps/dashboard/e2e/auth.setup.ts; do
  defer_check kind_tools_case run "$kind_tool_path"
done
for edge_only_path in \
    crates/codewire-dashboard-web/src/lib.rs \
    crates/codewire-dashboard-web/templates/admin-accounts.html \
    Caddyfile \
    proto/codewire/v1/environment.proto; do
  defer_check kind_tools_case omit "$edge_only_path"
done
run_paths_case mesh_policy_unknown pull_request refs/pull/181/head false "$all_product_pr" \
  scripts/checks/contracts/mesh-final-surface-policy.json \
  unexplained/new-surface.txt
run_present_paths_case design_token_unknown_contract pull_request refs/pull/22033/head false \
  "$all_product_pr" scripts/checks/contracts/design-token-unknown.json
run_paths_case empty pull_request refs/pull/19/head false "$policy" ''

contract_paths="$TMP/contract-fields.paths"
printf '%s\n' docs/guide.md > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/190/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths")"
assert_contract_field docs "$contract_output" classification changed
assert_contract_field docs "$contract_output" required_local_mode default
printf '%s\n' crates/codewire-server-core/tests/org_deletion_lifecycle.rs \
  > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/191/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths")"
assert_contract_field database "$contract_output" required_local_mode integration
printf '%s\n' Caddyfile > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/1911/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths")"
assert_contract_field edge "$contract_output" required_local_mode default
printf '%s\n' scripts/ci/images/build-push-runtime-images.sh > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/1914/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths")"
assert_contract_field protected_runtime_builder "$contract_output" required_local_mode default
printf '%s\n' scripts/ci/tests/test-kind-e2e-suites.sh > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/1912/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths")"
assert_contract_field kind_fixture "$contract_output" required_local_mode default
printf '%s\n' scripts/ci/tests/test-kind-e2e-suites.sh \
  scripts/ci/verify/kind/suites/integrated.sh > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/1913/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths")"
assert_contract_field kind_fixture_mixed "$contract_output" required_local_mode default
printf '%s\n' scripts/ci/tests/test-kind-cw-runtime.py \
  scripts/ci/tests/test-kind-cw-runtime-probe.py > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/19131/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths")"
assert_contract_field kind_runtime_fixtures "$contract_output" classification changed
assert_contract_field kind_runtime_fixtures "$contract_output" required_local_mode default
printf '%s\n' scripts/ci/tests/test-kind-cw-runtime.py \
  scripts/ci/tests/test-kind-cw-runtime-probe.py \
  scripts/ci/verify/kind/suites/integrated.sh > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/19132/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths")"
assert_contract_field kind_runtime_fixtures_mixed "$contract_output" classification changed
assert_contract_field kind_runtime_fixtures_mixed "$contract_output" required_local_mode default
printf '%s\n' scripts/ci/tests/test-dashboard-browser-gate.sh \
  scripts/ci/verify/kind/suites/dashboard-browser.sh > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/1914/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths")"
assert_contract_field dashboard_browser_gate_mixed "$contract_output" classification changed
assert_contract_field dashboard_browser_gate_mixed "$contract_output" required_local_mode default
printf '%s\n' unexplained/new-surface.txt > "$contract_paths"
contract_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/192/head \
  KIND_E2E_OPT_IN=false "$SELECTOR" "$contract_paths" 2>/dev/null)"
assert_contract_field unknown "$contract_output" classification unclassified
assert_contract_field unknown "$contract_output" required_local_mode full

diagnostic_paths="$TMP/diagnostic-output.paths"
printf '%s\n' Makefile scripts/checks/security/audit-runtime-images.sh \
  > "$diagnostic_paths"
diagnostic_output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/1520/head \
  KIND_E2E_OPT_IN=false \
  "$SELECTOR" --diagnostic-changed-files "$diagnostic_paths")"
if [ "$(sed -n '1p' <<<"$diagnostic_output")" != 'selector_version=v3' ] \
    || [ "$(sed -n '2p' <<<"$diagnostic_output")" != 'classification=changed' ] \
    || [[ "$(sed -n '3p' <<<"$diagnostic_output")" != selection='|valid:v3|'* ]] \
    || [ "$(sed -n '4p' <<<"$diagnostic_output")" != 'required_local_mode=default' ] \
    || [ "$(sed -n '5p' <<<"$diagnostic_output")" != 'changed_files<<EOF' ] \
    || [ "$(sed -n '6p' <<<"$diagnostic_output")" != 'Makefile' ] \
    || [ "$(sed -n '7p' <<<"$diagnostic_output")" != \
      'scripts/checks/security/audit-runtime-images.sh' ] \
    || [ "$(sed -n '8p' <<<"$diagnostic_output")" != 'EOF' ] \
    || [ "$(wc -l <<<"$diagnostic_output")" -ne 8 ]; then
  echo 'explicit changed-file diagnostic output contract is malformed' >&2
  printf '%s\n' "$diagnostic_output" >&2
  exit 1
fi
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=rust "$SELECTOR")"
assert_tokens dispatch_rust \
  'rust rust_curated_locks rust_workspace' "$dispatch_output"
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=transport "$SELECTOR")"
assert_tokens dispatch_transport \
  'static_guest_proof transport transport_derp_contract transport_pkg_codewire_coordinator transport_pkg_codewire_daemon transport_pkg_codewire_derp transport_pkg_codewire_local_vmm transport_pkg_codewire_mesh transport_pkg_codewire_netstack transport_pkg_codewire_tailnet transport_pkg_codewire_udp_relay transport_pkg_codewire_vmm_guest_probe' \
  "$dispatch_output"
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=contracts "$SELECTOR")"
assert_tokens dispatch_contracts \
  'contracts contracts_proto' "$dispatch_output"
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=go_support "$SELECTOR")"
assert_tokens dispatch_go_support \
  'go_consumer_interop go_support go_tailnet' "$dispatch_output"
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=ios "$SELECTOR")"
assert_tokens dispatch_ios 'ios' "$dispatch_output"
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=docs "$SELECTOR")"
assert_tokens dispatch_docs 'docs' "$dispatch_output"
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=policy "$SELECTOR")"
assert_tokens dispatch_policy 'ci_plan_tests ci_script_tests policy policy_shell repo_check_self_tests' "$dispatch_output"
grep -Fq '|policy_shell_omittable|' <<<"$dispatch_output"
grep -Fq '|ci_script_tests_omittable|' <<<"$dispatch_output"
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=all "$SELECTOR")"
assert_tokens dispatch_all "${all_product} ios" "$dispatch_output"
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=release "$SELECTOR")"
assert_tokens dispatch_release \
  'go_consumer_interop go_support release confidential_script_tests' "$dispatch_output"
# A release candidate dispatches Kind with edge_kind (Kind and Edge static
# verification) or all; a push to main may defer Kind to it.
dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=edge_kind "$SELECTOR")"
assert_tokens dispatch_edge_kind 'edge_kind kind kind_tools' "$dispatch_output"

grep -qF '"$CARGO_BIN" fetch --locked --manifest-path "$stage/Cargo.toml"' \
  "$ROOT/scripts/ci/verify/check-curated-rust-locks.sh"

contracts_proto_runner="$TMP/contracts-proto.sh"
go_support_runner="$TMP/go-support.sh"
awk '
  /^run_contracts_proto\(\) \{/ { capture = 1 }
  capture && /^run_contracts\(\) \{/ { exit }
  capture { print }
' "$ROOT/scripts/ci/verify/run-product-verification.sh" > "$contracts_proto_runner"
awk '
  /^run_go_support\(\) \{/ { capture = 1 }
  capture && /^run_web\(\) \{/ { exit }
  capture { print }
' "$ROOT/scripts/ci/verify/run-product-verification.sh" > "$go_support_runner"

# The two proto crates' build scripts compile their own descriptor sets (#4950).
grep -qF '"codewire/admin/v1/admin.proto"' "$ROOT/crates/codewire-admin-proto/build.rs"
grep -qF '"codewire/admin/v1/billing_catalog.proto"' "$ROOT/crates/codewire-admin-proto/build.rs"
grep -qF '"codewire/v1/environment.proto"' "$ROOT/crates/codewire-proto/build.rs"
grep -qF 'encode_file_descriptor_set()' "$ROOT/crates/codewire-proto/build.rs"
grep -qF 'encode_file_descriptor_set()' "$ROOT/crates/codewire-admin-proto/build.rs"
# CI installs buf's pinned release binary; the Makefile's proto-tools and the
# push check install the same version.
buf_version="$(sed -nE "s/^readonly BUF_VERSION='([0-9.]+)'$/\\1/p" "$ROOT/scripts/ci/verify/run-product-verification.sh")"
[[ "$buf_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
grep -qF "github.com/bufbuild/buf/cmd/buf@v$buf_version" "$ROOT/Makefile"
if grep -qF 'go install github.com/bufbuild/buf/cmd/buf@' "$ROOT/scripts/ci/verify/run-product-verification.sh"; then
  echo 'CI builds buf from source instead of its pinned release binary' >&2
  exit 1
fi
if rg -n 'tests/contract' "$contracts_proto_runner"; then
  echo 'Proto regeneration runs a general Go service-driver suite' >&2
  exit 1
fi
if grep -qF 'cd libs/tailnet' "$go_support_runner"; then
  echo 'go_tailnet still runs the retired Go tailnet oracle' >&2
  exit 1
fi
for retired_path in \
    apps/api \
    autoagent \
    libs/gen-go/coordinator \
    libs/gatewayauth \
    libs/daemon-proto/gen \
    tests/contract/coordinator \
    tests/contract/file \
    tests/contract/orchestration; do
  if [ -e "$ROOT/$retired_path" ]; then
    echo "retired former-Go implementation path remains: $retired_path" >&2
    exit 1
  fi
done
if rg -n 'apps/api/gen' \
    "$ROOT/Makefile" \
    "$ROOT/proto/buf.gen.codewire.yaml" \
    "$ROOT/proto/buf.gen.google-rpc-ts.yaml" \
    "$ROOT/proto/buf.gen.google-rpc-python.yaml" \
    "$ROOT/proto/README.md" \
    "$ROOT/docs/dev/PROTO-STYLE.md" \
    "$ROOT/scripts/ci/verify/run-product-verification.sh"; then
  echo 'active proto generation still references apps/api/gen' >&2
  exit 1
fi
if rg -n 'prepare_go_workspace|agent-sandbox|AGENT_SANDBOX' \
    "$ROOT/scripts/ci/verify/run-product-verification.sh"; then
  echo 'automatic verification still constructs the former external Go workspace' >&2
  exit 1
fi
grep -qF 'CoordinatorServiceName = "codewire.internal.v1.CoordinatorService"' \
  "$ROOT/libs/gen-go/codewire/internal/v1/internalv1connect/coordinate.connect.go"
if grep -qF 'replace github.com/codewiresh/codewire =>' \
    "$ROOT/tests/contract/go.mod"; then
  echo 'contract module still resolves through the retired apps/api module' >&2
  exit 1
fi
if rg -n 'openapi:|rest:freeze|validation:check-source|types:generate|api-client-go' \
    "$contracts_proto_runner"; then
  echo 'Proto/Connect contract mode contains transitional REST work' >&2
  exit 1
fi

if missing_mode_output="$(VERIFICATION_SELECTION='|valid:v3|contracts|complete|' \
    "$ROOT/scripts/ci/verify/run-product-verification.sh" contracts 2>&1)"; then
  echo 'Contracts runner accepted a selected family without a sub-mode' >&2
  exit 1
fi
grep -qF 'Contracts selected without contracts_proto' \
  <<<"$missing_mode_output"

# Every test the database family runs lives in a source file whose change
# selects that family (#3194): main commits c2b844b9a and 1f4c5898a changed the
# preview database matrix, which is ignored without TEST_DATABASE_URL, and it
# ran nowhere. Each database_lane_* cargo test names its package and either a
# --lib module filter (resolved to the deepest module file it names) or a
# --test target.
database_lane_sources="$(python3 - "$ROOT" <<'PY'
import os
import re
import sys

root = sys.argv[1]
runner = open(os.path.join(root, "scripts/ci/verify/run-integration-verification.sh")).read()
bodies = re.findall(r"^database_lane_[a-z_]+\(\) \{\n(.*?)^\}", runner, re.S | re.M)
if len(bodies) < 4:
    sys.exit("database lanes not found")
sources = set()
for body in bodies:
    for line in body.replace("\\\n", " ").splitlines():
        if "cargo test" not in line:
            continue
        words = line.split()
        package = os.path.join("crates", words[words.index("-p") + 1])
        if "--lib" in words:
            segments = [s for s in words[words.index("--lib") + 1].strip("'\"").split("::") if s]
            found = None
            for depth in range(1, len(segments) + 1):
                stem = os.path.join(package, "src", *segments[:depth])
                for candidate in (stem + ".rs", os.path.join(stem, "mod.rs")):
                    if os.path.exists(os.path.join(root, candidate)):
                        found = candidate
            if found is None:
                sys.exit(f"unresolved database lane module: {line.strip()}")
            sources.add(found)
        elif "--test" in words:
            target = os.path.join(package, "tests", words[words.index("--test") + 1] + ".rs")
            if not os.path.exists(os.path.join(root, target)):
                sys.exit(f"unresolved database lane test: {line.strip()}")
            sources.add(target)
        else:
            sys.exit(f"database lane test names neither --lib nor --test: {line.strip()}")
print("\n".join(sorted(sources)))
PY
)"
[ "$(wc -l <<<"$database_lane_sources")" -ge 40 ] || {
  echo 'database lane sources: fewer than expected; the runner parse drifted' >&2
  exit 1
}
database_lane_source_case() {
  local source="$1" paths="$TMP/database-lane-source.$BASHPID.paths" event output
  printf '%s\n' "$source" > "$paths"
  for event in push pull_request; do
    output="$(cd "$ROOT" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
      PATH="$EDGELESS_CARGO:$PATH" GITHUB_EVENT_NAME="$event" GITHUB_REF=refs/heads/main \
      KIND_E2E_OPT_IN=false "$SELECTOR" "$paths")"
    [[ "$(selection_value "$output")" == *'|database|'* ]] || {
      echo "database lane source ${source} does not select the database family on ${event}" >&2
      exit 1
    }
  done
}
while IFS= read -r source; do
  defer_check database_lane_source_case "$source"
done <<<"$database_lane_sources"
for runtime_input in fake.rs kubernetes.rs kubernetes/members.rs kubernetes/suspension.rs mod.rs; do
  run_paths_case "runtime_driver_selects_database_${runtime_input//[.\/]/_}" pull_request refs/pull/3628/head false \
    'database policy rust rust_pkg_codewire_orchestration_core service_integration service_orchestration' \
    "crates/codewire-orchestration-core/src/runtime/$runtime_input"
done
# The preview matrix, exactly: the orchestration families and database.
run_paths_case preview_database_tests_select_database push refs/heads/main false \
  'database policy rust rust_pkg_codewire_orchestration service_integration service_orchestration' \
  crates/codewire-orchestration/src/api/preview/authorization/database_tests.rs

# The integration runner's PostgreSQL harness, the helpers it sources that
# start PostgreSQL, and their tests qualify every family that runs against
# that PostgreSQL: database and all services (#3198). The helper list comes
# from the runner, so a new PostgreSQL helper needs this rule too.
integration_harness_sources="$(python3 - "$ROOT" <<'PY'
import os
import re
import sys

root = sys.argv[1]
runner_path = "scripts/ci/verify/run-integration-verification.sh"
runner = open(os.path.join(root, runner_path)).read()
sources = {runner_path}
for helper in re.findall(r'^\s*(?:source|\.)\s+"\$ROOT/([^"]+)"', runner, re.M):
    text = open(os.path.join(root, helper)).read()
    if re.search(r"postgres:[0-9]", text):
        sources.add(helper)
        test = os.path.join("scripts/ci/tests", "test-" + os.path.basename(helper))
        if os.path.exists(os.path.join(root, test)):
            sources.add(test)
if "scripts/ci/verify/integration-postgres.sh" not in sources:
    sys.exit("the runner no longer sources its PostgreSQL helper")
print("\n".join(sorted(sources)))
PY
)"
integration_harness_source_case() {
  local source="$1" paths="$TMP/integration-harness.$BASHPID.paths" event output token
  printf '%s\n' "$source" > "$paths"
  for event in push pull_request; do
    output="$(cd "$ROOT" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
      PATH="$EDGELESS_CARGO:$PATH" GITHUB_EVENT_NAME="$event" GITHUB_REF=refs/heads/main \
      KIND_E2E_OPT_IN=false "$SELECTOR" "$paths")"
    for token in database service_integration service_idp service_billing service_orchestration \
        service_coordinator service_temporal service_nats service_connectcore; do
      [[ "$(selection_value "$output")" == *"|${token}|"* ]] || {
        echo "integration harness ${source} does not select ${token} on ${event}" >&2
        exit 1
      }
    done
  done
}
while IFS= read -r source; do
  defer_check integration_harness_source_case "$source"
done <<<"$integration_harness_sources"

integration_runner="$ROOT/scripts/ci/verify/run-integration-verification.sh"
# The orchestration service and its smokes come from the wire contract's own
# test build. A separate binary build compiled the crate one more time.
orchestration_build_block="$(sed -n '/^build_orchestration_service() {/,/^}$/p' "$integration_runner")"
grep -qF -- '--bin codewire-orchestration --test wire_contract --no-run' <<<"$orchestration_build_block"
if grep -Eq 'cargo_ci build .*-p codewire-orchestration' <<<"$orchestration_build_block"; then
  echo 'services build the orchestration binaries apart from the wire contract test build' >&2
  exit 1
fi
grep -qF 'cargo clippy --locked -p codewire-credential-service --features enrollment --all-targets -- -D warnings' "$ROOT/scripts/ci/verify/run-product-verification.sh"
grep -qF 'listed_run "idp db_flow" "$logfile" DATABASE_URL="$DATABASE_URL_RUST" --' "$integration_runner"
grep -qF 'listed_run "idp two-factor replacement" "$logfile" DATABASE_URL="$DATABASE_URL_RUST" --' "$integration_runner"
# A lane's count comes from the tests it runs, never from a number here: a
# pull request's tests are built from it merged onto main (codewire#5311).
if grep -n 'assert_passed_count' "$integration_runner"; then
  echo 'a service lane checks a test count written in the script' >&2
  exit 1
fi
grep -qF 'selected service_connectcore && run_connect_auth_matrix' \
  "$integration_runner"
if rg -n 'run_connectcore|CONNECTCORE_BASE_URLS|go test.*connectcore' \
    "$integration_runner"; then
  echo 'Service integration still invokes the retired Go connectcore driver' >&2
  exit 1
fi
if rg -n 'CONNECTCORE_BASE_URLS|go test.*connectcore|./connectcore/' \
    "$ROOT/scripts/ci/verify/rust-stack-rehearsal.sh"; then
  echo 'Manual Rust rehearsal still invokes the retired Go connectcore driver' >&2
  exit 1
fi

for orchestration_runner in \
    "$integration_runner" \
    "$ROOT/scripts/ci/verify/rust-stack-rehearsal.sh"; do
  if rg -n '(^|[[:space:]])go test.*orchestration|\./orchestration/\.\.\.' \
      "$orchestration_runner"; then
    echo "Gate still invokes the retired Go orchestration driver: $orchestration_runner" >&2
    exit 1
  fi
done

for rust_owner_runner in \
    "$integration_runner" \
    "$ROOT/scripts/ci/verify/kind-e2e.sh" \
    "$ROOT/scripts/ci/verify/kind/common.sh" \
    "$ROOT/scripts/ci/verify/kind/suites/integrated.sh" \
    "$ROOT/scripts/ci/verify/kind/suites/final-fencing.sh" \
    "$ROOT/scripts/ci/verify/kind/suites/runtime-acceptance.sh" \
    "$ROOT/scripts/dev/dev-stack.sh"; do
  if rg -n '(^|[[:space:]])go (test|run|build)|apps/api/internal/e2e' \
      "$rust_owner_runner"; then
    echo "Rust-owned product runner still invokes a general Go driver: $rust_owner_runner" >&2
    exit 1
  fi
done

if rg -n 'apps/api/internal/e2e|test-e2e-kind|test-worker-kind' \
    "$ROOT/Makefile" "$ROOT/package.json"; then
  echo 'Active developer commands still expose the retired general Go product suite' >&2
  exit 1
fi

for billing_runner in \
    "$integration_runner" \
    "$ROOT/scripts/ci/verify/rust-stack-rehearsal.sh" \
    "$ROOT/scripts/ci/verify/kind/common.sh"; do
  if rg -n '(^|[[:space:]])go test.*billing|\./billing/\.\.\.|BILLING_STRIPE_CONFIGURED.*absent|billing is not enabled' \
      "$billing_runner"; then
    echo "Automatic gate still carries a retired Go or Stripe-disabled billing contract: $billing_runner" >&2
    exit 1
  fi
done
if [ -d "$ROOT/tests/contract/billing" ] \
    && find "$ROOT/tests/contract/billing" -maxdepth 1 -type f -name '*.go' \
      -print -quit | grep -q .; then
  echo 'Retired Go billing contract driver still exists' >&2
  exit 1
fi
if rg -n 'run_go_with_allowed_skip|go-output-policy|allowed_skip' \
    "$integration_runner" "$ROOT/scripts/ci/verify/run-product-verification.sh"; then
  echo 'Retired billing allowed-skip policy still exists' >&2
  exit 1
fi

derp_runner="$TMP/run-derp-contract.sh"
awk '
  /^run_derp_contract\(\) \{/ { capture = 1 }
  capture && /^run_transport\(\) \{/ { exit }
  capture { print }
' "$ROOT/scripts/ci/verify/run-product-verification.sh" > "$derp_runner"
# The local-vmm shard runs apart from the packages shard that builds binaries.
grep -qF 'cargo build --locked -p codewire-derp --bin codewire-derp' "$derp_runner" || {
  echo 'DERP runner must build the relay binary it starts' >&2
  exit 1
}
grep -qF "if grep -Eq -- '--- SKIP'" "$derp_runner"
grep -qF "|| ! grep -Eq -- '^[[:space:]]*--- PASS:'" "$derp_runner"
grep -qF '"$zigbuild_bin" clippy --locked -p codewire-local-vmm -p codewire-vmm-guest-probe \' \
  "$ROOT/scripts/ci/verify/check-darwin-cross.sh"
grep -qF '  -p codewire-confinement -p codewire-egress-worker \' \
  "$ROOT/scripts/ci/verify/check-darwin-cross.sh"
grep -qF 'exec "$zigbuild_bin" clippy --locked -p codewire-local-vmm -p codewire-confinement -p codewire-egress-worker \' \
  "$ROOT/scripts/ci/verify/check-darwin-cross.sh"
grep -qF -- '--target aarch64-apple-darwin -- -D warnings' \
  "$ROOT/scripts/ci/verify/check-darwin-cross.sh"

dispatch_output="$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=service_integration "$SELECTOR")"
assert_tokens dispatch_services \
  'service_billing service_connectcore service_coordinator service_idp service_integration service_nats service_orchestration service_temporal' \
  "$dispatch_output"

output_file="$TMP/github-output"
paths_file="$TMP/github-output.paths"
printf '%s\n' proto/codewire/v1/common.proto > "$paths_file"
# Clear any real event payload: a CI run's own pull request text must not
# opt this fixture into Kind.
env -u GITHUB_EVENT_PATH GITHUB_OUTPUT="$output_file" GITHUB_EVENT_NAME=pull_request \
  "$SELECTOR" "$paths_file" >/dev/null
assert_tokens github_output \
  'contracts contracts_proto go_consumer_interop go_support policy rust rust_pkg_codewire rust_pkg_codewire_cli rust_pkg_codewire_client rust_pkg_codewire_dashboard_core rust_pkg_codewire_dashboard_web rust_pkg_codewire_orchestration rust_pkg_codewire_orchestration_core rust_pkg_codewire_orchestration_worker rust_pkg_codewire_project_proto rust_pkg_codewire_proto sdk_go sdk_python sdk_ts transport transport_pkg_codewire_local_vmm transport_pkg_codewire_vmm_guest_probe web' \
  "$(cat "$output_file")"

# Exercise changed-range discovery, including fail-closed missing PR state.
repo="$TMP/ranges"
git init -q -b main "$repo"
git -C "$repo" config maintenance.auto false
git -C "$repo" config gc.auto 0
git -C "$repo" config user.name 'Selector Test'
git -C "$repo" config user.email selector@example.invalid
mkdir -p "$repo/docs"
printf 'base\n' > "$repo/docs/range.md"
git -C "$repo" add docs/range.md
git -C "$repo" -c commit.gpgsign=false commit -q -m base
base="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" switch -q -c feature
mkdir -p "$repo/crates/codewire-cli/src"
printf 'pub fn selected() {}\n' > "$repo/crates/codewire-cli/src/lib.rs"
git -C "$repo" add crates/codewire-cli/src/lib.rs
git -C "$repo" -c commit.gpgsign=false commit -q -m feature
git -C "$repo" remote add origin .
output="$(cd "$repo" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH -u GITHUB_ACTIONS -u GITHUB_SHA \
  GITHUB_EVENT_NAME=pull_request GITHUB_BASE_REF=main \
  VERIFICATION_REMOTE=origin KIND_E2E_OPT_IN=false "$SELECTOR")"
assert_tokens discovered_pr 'policy rust rust_pkg_codewire_cli' "$output"
# A head that contains the required main commit is selected as usual; one that
# lacks it is refused before discovery, with the repair (codewire#5146). The
# check reads the event's head, GITHUB_SHA, never HEAD.
feature_head="$(git -C "$repo" rev-parse HEAD)"
output="$(cd "$repo" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH -u GITHUB_ACTIONS -u GITHUB_SHA \
  GITHUB_EVENT_NAME=pull_request GITHUB_SHA="$feature_head" GITHUB_BASE_REF=main SELECT_PR_REQUIRED_MAIN_COMMIT="$base" \
  VERIFICATION_REMOTE=origin KIND_E2E_OPT_IN=false "$SELECTOR")"
assert_tokens discovered_pr_after_required_main 'policy rust rust_pkg_codewire_cli' "$output"
unmerged_main="$(git -C "$repo" -c commit.gpgsign=false commit-tree -p "$base" -m 'main only' "$base^{tree}")"
old_head_stdout="$TMP/old-head-pr.stdout"
old_head_stderr="$TMP/old-head-pr.stderr"
if (cd "$repo" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH -u GITHUB_ACTIONS -u GITHUB_SHA \
    GITHUB_EVENT_NAME=pull_request GITHUB_SHA="$feature_head" GITHUB_BASE_REF=main SELECT_PR_REQUIRED_MAIN_COMMIT="$unmerged_main" \
    VERIFICATION_REMOTE=origin KIND_E2E_OPT_IN=false \
    "$SELECTOR" >"$old_head_stdout" 2>"$old_head_stderr"); then
  echo 'selector accepted a pull request head that lacks the required main commit' >&2
  exit 1
fi
[ ! -s "$old_head_stdout" ] || {
  echo 'a refused pull request head emitted machine-readable output' >&2
  exit 1
}
grep -qF 'merge main into this pull request and push again' "$old_head_stderr"
# In CI a commit the check cannot find refuses the run: a narrower checkout
# must not switch the check off.
if (cd "$repo" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH GITHUB_ACTIONS=true \
    GITHUB_EVENT_NAME=pull_request GITHUB_SHA="$feature_head" GITHUB_BASE_REF=main \
    SELECT_PR_REQUIRED_MAIN_COMMIT=0123456789abcdef0123456789abcdef01234567 \
    VERIFICATION_REMOTE=origin KIND_E2E_OPT_IN=false \
    "$SELECTOR" >"$old_head_stdout" 2>"$old_head_stderr"); then
  echo 'selector accepted a pull request in CI without the commit it compares against' >&2
  exit 1
fi
[ ! -s "$old_head_stdout" ] || {
  echo 'a refused pull request head emitted machine-readable output' >&2
  exit 1
}
grep -qF 'a commit is missing from the checkout' "$old_head_stderr"
missing_stdout="$TMP/missing-pr.stdout"
missing_stderr="$TMP/missing-pr.stderr"
if (cd "$repo" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH -u GITHUB_ACTIONS -u GITHUB_SHA \
    GITHUB_EVENT_NAME=pull_request GITHUB_BASE_REF= \
    VERIFICATION_REMOTE=origin KIND_E2E_OPT_IN=false \
    "$SELECTOR" >"$missing_stdout" 2>"$missing_stderr"); then
  echo 'selector accepted a pull request without a baseline' >&2
  exit 1
fi
[ ! -s "$missing_stdout" ] || {
  echo 'failed baseline discovery emitted machine-readable output' >&2
  exit 1
}
grep -qF 'pull-request baseline is unavailable' "$missing_stderr"

git -C "$repo" switch -q main
printf 'main update\n' >> "$repo/docs/range.md"
git -C "$repo" add docs/range.md
git -C "$repo" -c commit.gpgsign=false commit -q -m docs
head="$(git -C "$repo" rev-parse HEAD)"
output="$(cd "$repo" && env -u GITHUB_OUTPUT \
  GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main \
  PUSH_BEFORE_SHA="$base" PUSH_AFTER_SHA="$head" "$SELECTOR")"
assert_tokens discovered_push policy "$output"

# A superseded main run verifies nothing (#3176). The push that superseded it
# compares with the newest commit main CI verified (main-ci-verdict.py base),
# which ci.yaml passes as PUSH_BEFORE_SHA, so the cumulative change selects
# what each commit would have; the push's own docs change alone selects only
# policy. Without a verified commit the push selects all product verification.
git -C "$repo" switch -q -c superseded-chain
mkdir -p "$repo/crates/codewire-cli/src"
printf 'pub fn superseded() {}\n' > "$repo/crates/codewire-cli/src/lib.rs"
git -C "$repo" add crates/codewire-cli/src/lib.rs
git -C "$repo" -c commit.gpgsign=false commit -q -m 'superseded rust change'
superseded="$(git -C "$repo" rev-parse HEAD)"
printf 'tip docs\n' >> "$repo/docs/range.md"
git -C "$repo" add docs/range.md
git -C "$repo" -c commit.gpgsign=false commit -q -m 'tip docs'
chain_tip="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" switch -q main
chain_push() { # BEFORE [UNVERIFIED] -> selector output
  (cd "$repo" && env -u GITHUB_OUTPUT \
    GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main \
    PUSH_BEFORE_SHA="$1" PUSH_AFTER_SHA="$chain_tip" \
    PUSH_BASE_UNVERIFIED="${2:-false}" "$SELECTOR" 2>"$TMP/chain.stderr")
}
assert_tokens chain_tip_alone policy "$(chain_push "$superseded")"
output="$(chain_push "$head")"
assert_tokens chain_from_verified_base 'policy rust rust_pkg_codewire_cli' "$output"
output="$(chain_push "$superseded" true)"
assert_contract_field chain_unverified "$output" classification unclassified
for token in policy rust rust_workspace transport database service_integration \
    web docs release deploy security edge_kind; do
  [[ "$(selection_value "$output")" == *"|${token}|"* ]] || {
    echo "chain_unverified: a push without a verified base did not select ${token}" >&2
    exit 1
  }
done
grep -Fxq 'main push: no verified main commit to compare with; selecting all product verification' \
  "$TMP/chain.stderr"
# Only a push to main reads it; a value other than false selects everything.
output="$(chain_push "$superseded" yes)"
assert_contract_field chain_unverified_any_value "$output" classification unclassified
output="$(cd "$repo" && env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/other \
  PUSH_BEFORE_SHA="$superseded" PUSH_AFTER_SHA="$chain_tip" PUSH_BASE_UNVERIFIED=true "$SELECTOR")"
assert_tokens chain_other_branch policy "$output"
missing_stdout="$TMP/zero-push.stdout"
missing_stderr="$TMP/zero-push.stderr"
if (cd "$repo" && env -u GITHUB_OUTPUT \
    GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main \
    PUSH_BEFORE_SHA=0000000000000000000000000000000000000000 \
    PUSH_AFTER_SHA="$head" "$SELECTOR" >"$missing_stdout" 2>"$missing_stderr"); then
  echo 'selector accepted a push without a baseline' >&2
  exit 1
fi
[ ! -s "$missing_stdout" ] || {
  echo 'failed push baseline discovery emitted machine-readable output' >&2
  exit 1
}
grep -qF 'push baseline is unavailable' "$missing_stderr"

# The previous tip of a rewritten main is not an ancestor, even if its tree
# is identical. Exercise real discovery, not an explicit changed-path fixture.
rewritten="$(printf 'metadata-only replacement\n' | git -C "$repo" -c commit.gpgsign=false \
  commit-tree "$(git -C "$repo" rev-parse "$chain_tip^{tree}")" -p "$head")"
git -C "$repo" diff --quiet "$chain_tip" "$rewritten"
if git -C "$repo" merge-base --is-ancestor "$chain_tip" "$rewritten"; then
  echo 'rewrite fixture did not produce a divergent graph' >&2
  exit 1
fi
output="$(cd "$repo" && env -u GITHUB_OUTPUT \
  GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main \
  PUSH_BEFORE_SHA="$chain_tip" PUSH_AFTER_SHA="$rewritten" PUSH_BASE_UNVERIFIED=true "$SELECTOR")"
assert_contract_field rewritten_main "$output" classification unclassified
assert_contract_field rewritten_main "$output" required_local_mode full
for token in policy policy_shell ci_script_tests rust rust_workspace transport database \
    service_integration web docs release deploy security edge_kind; do
  [[ "$(selection_value "$output")" == *"|${token}|"* ]] || {
    echo "rewritten_main: failed to select ${token}" >&2
    exit 1
  }
done
for ref in refs/heads/main refs/heads/other; do
  unverified=false
  [[ "$ref" != refs/heads/other ]] || unverified=true
  if (cd "$repo" && env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=push GITHUB_REF="$ref" \
      PUSH_BEFORE_SHA="$chain_tip" PUSH_AFTER_SHA="$rewritten" PUSH_BASE_UNVERIFIED="$unverified" \
      "$SELECTOR" >"$missing_stdout" 2>"$missing_stderr"); then
    echo 'selector accepted an unsupported divergent baseline' >&2
    exit 1
  fi
  [[ ! -s "$missing_stdout" ]] || { echo 'failed discovery emitted a contract' >&2; exit 1; }
done
if (cd "$repo" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH -u GITHUB_ACTIONS -u GITHUB_SHA GITHUB_EVENT_NAME=pull_request \
    GITHUB_BASE_REF= VERIFICATION_REMOTE=origin PUSH_BASE_UNVERIFIED=true \
    "$SELECTOR" >"$missing_stdout" 2>"$missing_stderr"); then
  echo 'main fallback accepted an unverified pull request baseline' >&2
  exit 1
fi
[[ ! -s "$missing_stdout" ]] || { echo 'failed PR discovery emitted a contract' >&2; exit 1; }
grep -qF 'pull-request baseline is unavailable' "$missing_stderr"

# A scheduled run (owner decision 2026-10-20) checks Kind alone against the
# commit the last successful scheduled run checked (SCHEDULE_BASELINE_SHA),
# while the switch defers Kind on a push to main; these cases use that copy.
# The scheduled marker keeps artifact facts from dispatching other groups.
feature="$(git -C "$repo" rev-parse feature)"
schedule_discover() { # BASELINE -> selector output; stderr in $TMP/schedule.stderr
  (cd "$repo" && env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
    GITHUB_EVENT_NAME=schedule GITHUB_REF=refs/heads/main GITHUB_SHA="$head" \
    SCHEDULE_BASELINE_SHA="$1" "$SELECTOR_KIND_OFF" 2>"$TMP/schedule.stderr")
}
output="$(schedule_discover "$base")"
assert_tokens schedule_unchanged_kind scheduled "$output"
assert_contract_field schedule_unchanged_kind "$output" classification scheduled
grep -Fxq "schedule: no Kind input changed since $base; Kind does not run" "$TMP/schedule.stderr"
for unknown_baseline in '' "$feature" 0000000000000000000000000000000000000000 not-a-commit; do
  output="$(schedule_discover "$unknown_baseline")"
  assert_tokens "schedule_unknown_${unknown_baseline:-empty}" 'kind scheduled' "$output"
  grep -Fxq 'schedule: no successful scheduled run to compare with; Kind runs' "$TMP/schedule.stderr"
done
schedule_paths() { # SELECTOR PATH... -> output; explicit paths stand for a known baseline
  local selector="$1"
  shift
  printf '%s\n' "$@" > "$TMP/schedule.paths"
  env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH PATH="$EDGELESS_CARGO:$PATH" \
    GITHUB_EVENT_NAME=schedule GITHUB_REF=refs/heads/main \
    "$selector" "$TMP/schedule.paths" 2>"$TMP/schedule.stderr"
}
output="$(schedule_paths "$SELECTOR_KIND_OFF" apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts \
  crates/codewire-cli/src/main.rs docs/dev/AGENT-WORKFLOW.md)"
assert_tokens schedule_kind_input 'kind scheduled' "$output"
grep -Fq 'schedule: a Kind input changed since' "$TMP/schedule.stderr"
assert_tokens schedule_no_kind_input scheduled \
  "$(schedule_paths "$SELECTOR_KIND_OFF" crates/codewire-cli/src/main.rs docs/dev/AGENT-WORKFLOW.md)"
assert_tokens schedule_unclassified 'kind scheduled' \
  "$(schedule_paths "$SELECTOR_KIND_OFF" unclassified-schedule-fixture.bin)"
# While the switch gives pushes to main their Kind again, a schedule runs
# nothing, changed Kind inputs or not, and says why.
assert_tokens schedule_switch_on scheduled \
  "$(schedule_paths "$SELECTOR_KIND_ON" apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts)"
grep -Fxq 'schedule: a push to main runs Kind (main-push-switch.sh); the schedule runs nothing' \
  "$TMP/schedule.stderr"
# The checked-in tree schedules as its own switch says.
if [ -n "$MAIN_PUSH_KIND" ]; then
  schedule_twin="$SELECTOR_KIND_ON"
else
  schedule_twin="$SELECTOR_KIND_OFF"
fi
[ "$(schedule_paths "$SELECTOR" apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts)" \
  = "$(schedule_paths "$schedule_twin" apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts)" ] || {
  echo 'the checked-in selector does not schedule as its switch says' >&2
  exit 1
}
# Dispatch: a scheduled selection dispatches the Kind shards alone, even with
# every artifact fact affected, and an unchanged one dispatches nothing.
for scheduled_selection in '|valid:v3|kind|scheduled|complete|' '|valid:v3|scheduled|complete|'; do
  : > "$TMP/schedule-dispatch.out"
  VERIFICATION_SELECTION="$scheduled_selection" VERIFICATION_TESTED_TREE_RECEIPT=fallback \
    CW_PACKAGE_SELECTED=true DESKTOP_PACKAGE_SELECTED=true \
    GITHUB_OUTPUT="$TMP/schedule-dispatch.out" \
    "$ROOT/scripts/ci/select/emit-verification-matrices.sh"
  dispatched_groups="$({ grep '=true$' "$TMP/schedule-dispatch.out" || true; } | tr '\n' ' ')"
  if [[ "$scheduled_selection" == *'|kind|'* ]]; then
    [ "$dispatched_groups" = 'edge_kind_expected=true ' ] || {
      echo "a scheduled Kind run dispatched more than Kind: $dispatched_groups" >&2; exit 1; }
  else
    [ -z "$dispatched_groups" ] || {
      echo "an unchanged scheduled run dispatched $dispatched_groups" >&2; exit 1; }
  fi
done

# The one switch (main-push-switch.sh, owner decision 2026-10-20). False: a
# push to main selects no Kind and says so in one plain line; Edge static
# verification and the local mode stay. True: today's selection, Kind
# included. Nothing else differs, and no other event reads it.
deferred_line='main push: Kind deferred to the scheduled or dispatched Kind run (owner decision 2026-10-20)'
switch_push() { # SELECTOR PATH... -> output; stderr in $TMP/switch.stderr
  local selector="$1"
  shift
  printf '%s\n' "$@" > "$TMP/switch.paths"
  env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH PATH="$EDGELESS_CARGO:$PATH" \
    GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main KIND_E2E_OPT_IN=false \
    "$selector" "$TMP/switch.paths" 2>"$TMP/switch.stderr"
}
output="$(switch_push "$SELECTOR_KIND_OFF" apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts)"
assert_tokens main_push_switch_off 'edge_kind kind_tools policy web' "$output"
assert_contract_field main_push_switch_off "$output" required_local_mode default
[ "$(grep -Fxc "$deferred_line" "$TMP/switch.stderr")" = 1 ] || {
  echo 'a main push that deferred Kind did not say so in one line' >&2; exit 1; }
output="$(switch_push "$SELECTOR_KIND_ON" apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts)"
assert_tokens main_push_switch_on 'edge_kind kind kind_tools policy web' "$output"
assert_contract_field main_push_switch_on "$output" required_local_mode default
! grep -Fq 'Kind deferred' "$TMP/switch.stderr" || {
  echo 'a main push that runs Kind said it deferred Kind' >&2; exit 1; }
# A push that selects no Kind defers nothing and says nothing.
assert_tokens main_push_switch_off_docs policy \
  "$(switch_push "$SELECTOR_KIND_OFF" docs/dev/AGENT-WORKFLOW.md)"
! grep -Fq 'Kind deferred' "$TMP/switch.stderr" || {
  echo 'a main push without Kind said it deferred Kind' >&2; exit 1; }
# A merge-queue batch (an mq/ push, infra#2599) runs no Kind under either
# switch, as its pull requests ran none, and says so in one line.
for switch_selector in "$SELECTOR_KIND_ON" "$SELECTOR_KIND_OFF"; do
  printf '%s\n' apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts > "$TMP/switch.paths"
  output="$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH PATH="$EDGELESS_CARGO:$PATH" \
    GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/mq/1795037122234 KIND_E2E_OPT_IN=false \
    "$switch_selector" "$TMP/switch.paths" 2>"$TMP/switch.stderr")"
  assert_tokens mq_batch_no_kind 'edge_kind kind_tools policy web' "$output"
  [ "$(grep -Fxc 'merge-queue batch: Kind is not run, as on its pull requests' "$TMP/switch.stderr")" = 1 ] || {
    echo 'a merge-queue batch ran Kind, or did not say it left Kind out' >&2; exit 1; }
done
# The checked-in tree behaves as its own switch says.
assert_tokens main_push_switch_checked_in "edge_kind ${MAIN_PUSH_KIND} kind_tools policy web" \
  "$(switch_push "$SELECTOR" apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts)"
# Pull requests (ci-full, kind-e2e) and dispatches read no switch.
for switch_selector in "$SELECTOR_KIND_ON" "$SELECTOR_KIND_OFF"; do
  [ "$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH PATH="$EDGELESS_CARGO:$PATH" \
      GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/7/head KIND_E2E_OPT_IN=true \
      "$switch_selector" "$TMP/switch.paths" 2>/dev/null)" \
    = "$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH PATH="$EDGELESS_CARGO:$PATH" \
      GITHUB_EVENT_NAME=pull_request GITHUB_REF=refs/pull/7/head KIND_E2E_OPT_IN=true \
      "$SELECTOR" "$TMP/switch.paths" 2>/dev/null)" ] || {
    echo 'the main-push switch changed a pull request' >&2; exit 1; }
  assert_tokens "dispatch_edge_kind_${switch_selector##*/switch-}" 'edge_kind kind kind_tools' \
    "$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch VERIFICATION_REQUEST=edge_kind \
      "$switch_selector")"
done
# Any other value fails without a machine-readable selection.
invalid_switch_selector="$(selector_with_switch maybe)"
if switch_push "$invalid_switch_selector" docs/dev/AGENT-WORKFLOW.md >"$TMP/switch-invalid.out"; then
  echo 'the selector accepted an invalid main-push switch' >&2
  exit 1
fi
[ ! -s "$TMP/switch-invalid.out" ] && grep -Fq 'MAIN_PUSH_RUNS_KIND_AND_DRY_RUN must be true or false' "$TMP/switch.stderr"

# The workflow's structure (its job graph, trusted dispatch, tested-tree and
# superseded gating, runners, timeouts and credentials) is proven by parsing it
# in test-ci-workflow-structure.py, which Policy's CI-script tests run. The
# checks below execute what the workflow and the runner do; they keep each job
# block for the steps they run.
job_block() {
  awk -v wanted="$1" '
    $0 == "  " wanted ":" { capture = 1 }
    capture && $0 ~ /^  [A-Za-z0-9_-]+:$/ && $0 != "  " wanted ":" { exit }
    capture { print }
  ' "$WORKFLOW"
}
for job_id in policy standard contracts tooling database services-control services-runtime \
    edge-kind required-verification verification-selection; do
  job_block "$job_id" > "$TMP/${job_id}.yaml"
  [ -s "$TMP/${job_id}.yaml" ] || { echo "ci.yaml has no ${job_id} job" >&2; exit 1; }
done
defer_slow_check python3 -B "$ROOT/scripts/ci/tests/test-kind-build-workflow.py"
[ "$(VERIFICATION_SELECTION='|valid:v3|policy_shell|complete|' "$ROOT/scripts/ci/verify/run-product-verification.sh" tooling-parts)" = policy-shell ] || {
  echo 'heavy ShellCheck lacks trusted policy_shell dispatch' >&2
  exit 1
}
policy_block="$TMP/policy.yaml"
if grep -Eq 'run:.*docker|setup-bun|setup-go|curl |wget ' "$policy_block"; then
  echo 'policy: sealed policy job gained a Docker or network-tool setup dependency' >&2
  exit 1
fi

# The local merge check and its workflow are gone (#3119 step 2.3): pull-request
# CI is the merge gate.
for retired in .gitea/workflows/merge-check.yaml scripts/ci/receipts/local-prepush-receipt.py \
    scripts/ci/receipts/ci-merge-check.py scripts/ci/select/merge-gate.tsv \
    scripts/ci/select/merge-gate.py scripts/ci/plan/verified-base.py; do
  [ ! -e "$ROOT/$retired" ] || {
    echo "the retired local merge gate remains: $retired" >&2
    exit 1
  }
done
if rg -n -- '--for-merge|--emit-receipt|CODEWIRE_PREFLIGHT_MODE' "$ROOT/scripts/dev" "$ROOT/.githooks"; then
  echo 'the local merge gate or its receipts remain' >&2
  exit 1
fi

control_block="$TMP/services-control.yaml"
runtime_block="$TMP/services-runtime.yaml"
for block in "$control_block" "$runtime_block"; do
  if grep -qF "contains(needs.verification-selection.outputs.selection, '|service_integration|')" "$block"; then
    echo "$(basename "$block"): coarse service_integration gating remains" >&2
    exit 1
  fi
done
for token in service_idp service_coordinator service_billing service_connectcore \
    service_orchestration service_nats; do
  grep -qF "$token" "$ROOT/scripts/dev/preflight.sh" || {
    echo "preflight: the service scope omits ${token}" >&2
    exit 1
  }
done

extract_service_scope_script() {
  local block="$1" script="$2"
  awk '
    /name: Resolve service .* scope/ { resolver = 1 }
    resolver && /^        run: \|$/ { capture = 1; next }
    capture && /^      - / { exit }
    capture { sub(/^          /, ""); print }
  ' "$block" > "$script"
  [ -s "$script" ] || {
    echo "$(basename "$block"): scope resolver script is absent" >&2
    exit 1
  }
  bash -n "$script"
}

run_service_scope_case() {
  local name="$1" script="$2" selection="$3" expected="$4"
  local output="$TMP/${name}.scope-output"
  : > "$output"
  VERIFICATION_SELECTION="$selection" GITHUB_OUTPUT="$output" bash "$script"
  grep -Fxq "selected=${expected}" "$output" || {
    echo "${name}: expected selected=${expected}" >&2
    exit 1
  }
}

control_scope_script="$TMP/services-control-scope.sh"
runtime_scope_script="$TMP/services-runtime-scope.sh"
extract_service_scope_script "$control_block" "$control_scope_script"
extract_service_scope_script "$runtime_block" "$runtime_scope_script"
run_service_scope_case control_selected "$control_scope_script" \
  '|valid:v3|service_billing|service_integration|complete|' true
run_service_scope_case control_rejects_runtime "$control_scope_script" \
  '|valid:v3|service_integration|service_orchestration|complete|' false
run_service_scope_case runtime_selected "$runtime_scope_script" \
  '|valid:v3|service_integration|service_orchestration|complete|' true
run_service_scope_case runtime_rejects_control "$runtime_scope_script" \
  '|valid:v3|service_billing|service_integration|complete|' false
run_service_scope_case both_reject_unscoped "$control_scope_script" \
  '|valid:v3|service_integration|complete|' false
run_service_scope_case both_reject_unscoped_runtime "$runtime_scope_script" \
  '|valid:v3|service_integration|complete|' false
run_service_scope_case temporal_modifier_rejects_control "$control_scope_script" \
  '|valid:v3|service_integration|service_temporal|complete|' false
run_service_scope_case temporal_modifier_rejects_runtime "$runtime_scope_script" \
  '|valid:v3|service_integration|service_temporal|complete|' false
run_service_scope_case billing_temporal_selects_control "$control_scope_script" \
  '|valid:v3|service_billing|service_integration|service_temporal|complete|' true
run_service_scope_case orchestration_temporal_selects_runtime "$runtime_scope_script" \
  '|valid:v3|service_integration|service_orchestration|service_temporal|complete|' true
# Each service runs in exactly its own plane: the control plane takes idp,
# coordinator, billing and the Connect core; the runtime plane orchestration
# and NATS.
for token in service_idp service_coordinator service_billing service_connectcore; do
  run_service_scope_case "control_owns_${token}" "$control_scope_script" \
    "|valid:v3|service_integration|${token}|complete|" true
  run_service_scope_case "runtime_omits_${token}" "$runtime_scope_script" \
    "|valid:v3|service_integration|${token}|complete|" false
done
for token in service_orchestration service_nats; do
  run_service_scope_case "runtime_owns_${token}" "$runtime_scope_script" \
    "|valid:v3|service_integration|${token}|complete|" true
  run_service_scope_case "control_omits_${token}" "$control_scope_script" \
    "|valid:v3|service_integration|${token}|complete|" false
done

selection_block="$TMP/verification-selection.yaml"
if grep -Eq '^    runs-on: (ubuntu-latest|untrusted-validation|ci-kind|kind-e2e|trusted-plan|protected-delivery|protected-dev-observer)$' "$WORKFLOW"; then
  echo 'Codewire CI still depends on a legacy compatibility label' >&2
  exit 1
fi
if [ "${POLICY_PLANNER_TESTS_SEPARATE:-0}" != 1 ]; then
  defer_slow_check python3 "$ROOT/scripts/ci/plan/tests/test_plan_main_push.py"
  # Main CI's verdict, and the final job that starts Dev delivery from it (#2892).
  defer_slow_check python3 -B "$ROOT/scripts/ci/plan/tests/test_main_ci_verdict.py"
fi
defer_slow_check python3 -B "$ROOT/scripts/ci/tests/test-rerun-dev-publish.py"
defer_slow_check python3 -B "$ROOT/scripts/ci/tests/test-rerun-egress-pin-propose.py"
defer_slow_check python3 -B "$ROOT/scripts/ci/tests/test-wait-for-dev-delivery-turn.py"
defer_slow_check python3 -B "$ROOT/scripts/ci/tests/test-dev-delivery-failure.py"
# A pull request's run stops at its first failed job (infra#1632).
defer_slow_check python3 -B "$ROOT/scripts/ci/tests/test-fail-fast-watch.py"
# At most six pull request runs at once, oldest first (infra#2471).
defer_slow_check python3 -B "$ROOT/scripts/ci/tests/test-pr-admission.py"
if grep -qF 'selector_version=v2' "$selection_block" \
    || grep -qF 'One-time contract bridge' "$selection_block"; then
  echo 'verification selection retains a superseded v2 transition bridge' >&2
  exit 1
fi

if [ "${POLICY_PLANNER_TESTS_SEPARATE:-0}" != 1 ]; then
  defer_slow_check python3 "$ROOT/scripts/ci/plan/tests/test_planner.py" \
    PlannerFixtureTests.test_go_sdk_only_change_emits_unselected_cw_and_desktop_outputs \
    PlannerFixtureTests.test_missing_cargo_fails_closed_with_diagnostic
fi

for legacy_job in rust go-support web sdk-go sdk-ts sdk-python \
    service-integration transport release deploy security; do
  if grep -qF "  ${legacy_job}:" "$WORKFLOW"; then
    echo "legacy per-family runner job remains: ${legacy_job}" >&2
    exit 1
  fi
done

# CI packages no cw release asset: the release workflows build and package
# every target (#3119 A13).
if grep -qE '^  cw-release-assets:$|package-cw-release\.sh' "$WORKFLOW"; then
  echo 'product CI still packages cw release assets' >&2
  exit 1
fi

# Tooling installs Bun for every family that runs it: security_js on its own
# runs `bun install` and the noVNC rebuild (#3223), and failed with "bun:
# command not found" when only dev_smoke_script_tests installed it.
tooling_bun="$(grep -A1 -F 'uses: noel/setup-bun@' "$TMP/tooling.yaml" | grep -F 'if:' || true)"
for family in dev_smoke_script_tests security_js; do
  if ! grep -qF "contains(needs.verification-selection.outputs.selection, '|${family}|')" <<<"$tooling_bun"; then
    echo "tooling: ${family} runs Bun but its job does not install it" >&2
    exit 1
  fi
done
standard_block="$TMP/standard.yaml"
if grep -A1 -F 'uses: noel/setup-bun@' "$standard_block" \
    | grep -qF "contains(needs.verification-selection.outputs.selection, '|policy|')"; then
  echo 'standard: policy-only verification still installs Bun' >&2
  exit 1
fi
# Contracts runs in its own job (infra#1534): Standard sets up nothing for it.
if grep -qE "'\|contracts(_proto)?\|'" "$standard_block"; then
  echo 'standard: a step still runs for Contracts, which has its own job' >&2
  exit 1
fi
if grep -qE -- '- name: Run (Contracts|Go support|Web|Docs|SDK |iOS)' "$standard_block"; then
  echo 'standard: a family kept its own step beside the side-by-side step' >&2
  exit 1
fi
# Contracts runs in its own job (infra#1534), never inside Standard.
if awk '/^(run_standard|run_standard_family)\(\) \{$/ { on = 1 } on { print } on && /^}$/ { on = 0 }' \
    "$ROOT/scripts/ci/verify/run-product-verification.sh" | grep -qE 'run_contracts|selected contracts'; then
  echo 'standard: Contracts still runs inside Standard' >&2
  exit 1
fi

for contract in \
    'confidential-script-tests|confidential_script_tests' \
    'dev-smoke-script-tests|dev_smoke_script_tests' \
    'release|release' \
    'deploy|deploy' \
    'security|security'; do
  family="${contract%%|*}"
  token="${contract##*|}"
  [ "$(VERIFICATION_SELECTION="|valid:v3|${token}|complete|" "$ROOT/scripts/ci/verify/run-product-verification.sh" tooling-parts)" = "$family" ] || {
    echo "tooling: ${family} is not isolated to ${token}" >&2
    exit 1
  }
done

# The iOS family (run-product-verification.sh run_ios_swift_package, run only
# on the ios token through standard_families).
ios_run_block="$(awk '$0 == "run_ios_swift_package() {" { on = 1 } on { print } on && $0 == "}" { exit }' \
  "$ROOT/scripts/ci/verify/run-product-verification.sh")"
if grep -qF -- '--mount "type=bind' <<<"$ios_run_block"; then
  echo 'standard: iOS package tests must not assume the nested runner host path' >&2
  exit 1
fi
if grep -qF 'swift-actions/setup-swift@' "$standard_block"; then
  echo 'standard: iOS verification must not depend on an external Swift keyserver' >&2
  exit 1
fi

database_block="$TMP/database.yaml"
services_control_block="$TMP/services-control.yaml"
services_runtime_block="$TMP/services-runtime.yaml"
for integration_block in "$database_block" "$services_control_block" "$services_runtime_block"; do
  # The network extraction the JSON cases below exercise.
  grep -qF "| jq -er 'keys[]'" "$integration_block"
  if grep -qF '{{println $name}}' "$integration_block"; then
    echo 'integration network discovery can emit a phantom blank network' >&2
    exit 1
  fi
  if grep -qF -- '-p 127.0.0.1::5432' "$integration_block"; then
    echo 'integration job publishes Postgres onto the DinD sidecar loopback' >&2
    exit 1
  fi
done

# Match the workflow's value-blind JSON-key extraction. Docker appends a
# newline after its Go-template output; JSON parsing must still produce exactly
# one array element for one bounded network and reject zero or multiple names.
assert_network_count() {
  local payload="$1" expected="$2"
  local -a parsed=()
  mapfile -t parsed < <(printf '%s\n' "$payload" | jq -er 'keys[]')
  if [ "${#parsed[@]}" -ne "$expected" ]; then
    echo "network discovery count mismatch: expected=$expected actual=${#parsed[@]}" >&2
    exit 1
  fi
}
assert_network_count '{"WORKFLOW-bounded":{}}' 1
assert_network_count '{}' 0
assert_network_count '{"bridge":{},"WORKFLOW-bounded":{}}' 2
if rg -n 'run-integration-verification\.sh services([^_-]|$)|"\$INTEGRATION_RUNNER" services([^_-]|$)' \
    "$WORKFLOW" "$ROOT/scripts/dev"; then
  echo 'automatic verification retains the oversized combined service integration mode' >&2
  exit 1
fi

edge_kind_block="$TMP/edge-kind.yaml"
# Static edge checks run in tooling, so an edge-only selection starts no Kind leg.
[ "$(VERIFICATION_SELECTION='|valid:v3|edge_kind|complete|' \
  "$ROOT/scripts/ci/verify/run-product-verification.sh" tooling-parts)" = edge ]
if grep -qF 'run-product-verification.sh edge' "$edge_kind_block"; then
  echo 'edge-kind: static edge checks moved back into a Kind shard' >&2
  exit 1
fi
# The probe fixture runs as the workspace user: directly for a developer, and
# through a privilege drop where the hosted job is root. Execute the checked-in
# helper against a stub tree for both identities.
probe_fixture_runner="$TMP/probe-fixture-runner.sh"
awk '
  /^run_kind_cw_runtime_probe_fixture\(\) \{/ { capture = 1 }
  capture { print }
  capture && $0 == "}" { exit }
' "$ROOT/scripts/ci/verify/run-product-verification.sh" > "$probe_fixture_runner"
# Hosted, the copy sits in a fresh directory under the filesystem root: the
# probe refuses any group- or world-writable ancestor, such as /tmp.
grep -Fxq '  local parent="${1:-/}"' "$probe_fixture_runner" || {
  echo 'hosted probe fixture must copy the tree directly under the filesystem root' >&2
  exit 1
}
probe_fixture_tree="$TMP/probe-fixture-tree"
mkdir -p "$probe_fixture_tree/bin" "$probe_fixture_tree/scripts/ci/tests"
git -C "$probe_fixture_tree" init -q
printf 'fixture\n' > "$probe_fixture_tree/scripts/ci/tests/test-kind-cw-runtime-probe.py"
git -C "$probe_fixture_tree" add -A
git -C "$probe_fixture_tree" -c user.name=fixture -c user.email=fixture@example.invalid \
  commit -q -m fixture
for probe_tool in id python3 chown setpriv; do
  cat > "$probe_fixture_tree/bin/$probe_tool" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
tool="$(basename "$0")"
case "$tool" in
  id) printf '%s\n' "$PROBE_FIXTURE_UID"; exit 0 ;;
  python3)
    printf 'python3 cwd=%s uid=%s args=%s\n' "$PWD" "${PROBE_FIXTURE_DROPPED:-direct}" "$*" >> "$PROBE_FIXTURE_CALLS"
    [ -d .tmp ] || [ "${PROBE_FIXTURE_DROPPED:-direct}" = direct ]
    exit "${PROBE_FIXTURE_STATUS:-0}" ;;
  chown) printf 'chown %s\n' "$*" >> "$PROBE_FIXTURE_CALLS"; exit 0 ;;
  setpriv)
    printf 'setpriv %s %s %s\n' "$1" "$2" "$3" >> "$PROBE_FIXTURE_CALLS"
    shift 3
    PROBE_FIXTURE_DROPPED=1000 exec "$@" ;;
esac
SH
  chmod +x "$probe_fixture_tree/bin/$probe_tool"
done
run_probe_fixture_case() {
  local uid="$1" status="$2"
  : > "$TMP/probe-fixture-calls"
  (
    cd "$probe_fixture_tree"
    env PATH="$probe_fixture_tree/bin:$PATH" PROBE_FIXTURE_UID="$uid" PROBE_FIXTURE_STATUS="$status" \
      PROBE_FIXTURE_CALLS="$TMP/probe-fixture-calls" \
      bash -euo pipefail -c 'source "$1"; run_kind_cw_runtime_probe_fixture "$2"' _ "$probe_fixture_runner" "$TMP"
  )
}
run_probe_fixture_case 1000 0
[ "$(cat "$TMP/probe-fixture-calls")" = "python3 cwd=$probe_fixture_tree uid=direct args=-B scripts/ci/tests/test-kind-cw-runtime-probe.py" ] || {
  echo 'workspace-user probe fixture must run directly in the checkout' >&2
  exit 1
}
run_probe_fixture_case 0 0
grep -Eq '^chown -R 1000:1000 .*/codewire-cw-probe-fixture\.[A-Za-z0-9]+/tree$' "$TMP/probe-fixture-calls" || {
  echo 'root probe fixture must own a private copy as the workspace user' >&2
  exit 1
}
grep -Fxq 'setpriv --reuid=1000 --regid=1000 --clear-groups' "$TMP/probe-fixture-calls" || {
  echo 'root probe fixture must drop to the workspace user' >&2
  exit 1
}
grep -Eq '^python3 cwd=.*/codewire-cw-probe-fixture\.[A-Za-z0-9]+/tree uid=1000 args=-B scripts/ci/tests/test-kind-cw-runtime-probe.py$' \
  "$TMP/probe-fixture-calls" || {
  echo 'root probe fixture must run the committed copy as the workspace user' >&2
  exit 1
}
if run_probe_fixture_case 0 7; then
  echo 'root probe fixture accepted a failed fixture' >&2
  exit 1
fi
if run_probe_fixture_case 1000 7; then
  echo 'workspace-user probe fixture accepted a failed fixture' >&2
  exit 1
fi
[ -z "$(find "$TMP" -maxdepth 1 -name 'codewire-cw-probe-fixture.*' -print -quit)" ] || {
  echo 'root probe fixture left its private copy behind' >&2
  exit 1
}

if grep -qF '    name: Manual diagnostics' "$WORKFLOW" \
  || grep -qF '  diagnostics:' "$WORKFLOW" \
  || grep -qF 'DIAGNOSTICS_RESULT' "$WORKFLOW" \
  || grep -qF '      - diagnostics' "$WORKFLOW"; then
  echo 'product CI must not contain or depend on manual diagnostics' >&2
  exit 1
fi

if rg -n 'cr-golden|diagnostic_cr_golden|go_cr_golden|TestGolden.*-update' \
    "$WORKFLOW" "$SELECTOR" \
    "$ROOT/scripts/ci/verify/run-product-verification.sh"; then
  echo 'retired Go CR-golden diagnostic remains wired' >&2
  exit 1
fi

# The start-latency measurement is dispatch-only, reads with its own job token
# on the Lite pool, and runs only the vendored collector its checksum names.
START_LATENCY_WORKFLOW="$ROOT/.gitea/workflows/ci-start-latency.yaml"
(cd "$ROOT/scripts/ci/measure" &&
  sha256sum --check --strict --quiet forgejo-ci-start-latency.sha256) || {
  echo 'vendored start-latency collector does not match its recorded sha256' >&2
  exit 1
}
if grep -Eq '^  (push|pull_request|pull_request_target|schedule|workflow_run):' \
    "$START_LATENCY_WORKFLOW" \
  || grep -Eq '^permissions:|enable-openid-connect|secrets\.' "$START_LATENCY_WORKFLOW"; then
  echo 'start-latency measurement must stay dispatch-only and credential-free' >&2
  exit 1
fi

# The #3144 done measures are dispatch-only and read with their own job token
# on the Lite pool, from a full checkout for merge ancestry.
DONE_MEASURES_WORKFLOW="$ROOT/.gitea/workflows/ci-done-measures.yaml"
if grep -Eq '^  (push|pull_request|pull_request_target|schedule|workflow_run):' \
    "$DONE_MEASURES_WORKFLOW" \
  || grep -Eq '^permissions:|enable-openid-connect|secrets\.' "$DONE_MEASURES_WORKFLOW"; then
  echo 'done measures must stay dispatch-only and credential-free' >&2
  exit 1
fi

required_block="$TMP/required-verification.yaml"
if grep -Eq 'promotion-receipt-(publish|consume)|RECEIPT_(PUBLISH|CONSUME)_RESULT' \
    "$WORKFLOW"; then
  echo 'required CI retains synthetic promotion receipt transport' >&2
  exit 1
fi

if rg -ni 'migration[ _-](static|integration)' "$WORKFLOW"; then
  echo 'automatic workflow retains historical migration terminology' >&2
  exit 1
fi
if grep -qF 'diagnostics' "$required_block" \
  || grep -qF 'DIAGNOSTICS_RESULT' "$required_block"; then
  echo 'required CI must not wait on manual diagnostics' >&2
  exit 1
fi
grep -qF 'scripts/ci/select/select-verification.sh' "$ROOT/scripts/dev/preflight.sh"
if [ "$(grep -cE '^[[:space:]]*run_selected_family policy policy ' \
    "$ROOT/scripts/dev/preflight.sh")" -ne 1 ]; then
  echo 'local preflight must invoke the shared policy family exactly once' >&2
  exit 1
fi
if grep -Eq 'run_policy_local|scripts/checks/repo_checks.py|test-rust-owned-fixtures.sh|test-dashboard-image-network-probe.sh' \
    "$ROOT/scripts/dev/preflight.sh"; then
  echo 'local preflight still owns a private policy checklist' >&2
  exit 1
fi
# Policy core is two parts that local merge qualification runs side by side:
# the repository rules, which run on every change, and the CI-script tests,
# which run when the trusted selection asks for them (#3119 A6). Together they
# are the shared core: every step is in exactly one part, the aggregate runs
# the core parts the runner lists, and the policy family runs exactly the
# parts the runner lists for the selection.
shared_policy_core="$TMP/shared-policy-core.sh"
product_runner="$ROOT/scripts/ci/verify/run-product-verification.sh"
policy_function() {
  awk -v name="$1" '
    $0 == name "() {" { capture = 1 }
    capture { print }
    capture && /^}$/ { exit }
  ' "$product_runner"
}
{ policy_function run_repo_rules; policy_function run_ci_script_tests; } > "$shared_policy_core"
policy_steps() {
  grep -E '^  (scripts/|crates/|python3 )' | LC_ALL=C sort
}
[ -z "$(policy_function run_repo_rules | policy_steps | uniq -d)" ] \
  && [ -z "$(policy_function run_ci_script_tests | policy_steps | uniq -d)" ] \
  && [ -z "$(LC_ALL=C comm -12 <(policy_function run_repo_rules | policy_steps) \
      <(policy_function run_ci_script_tests | policy_steps))" ] || {
  echo 'a policy core step is repeated or belongs to both parts' >&2
  exit 1
}
[ -n "$(policy_function run_repo_rules | policy_steps)" ] \
  && [ -n "$(policy_function run_ci_script_tests | policy_steps)" ] || {
  echo 'a policy core part has no steps' >&2
  exit 1
}
# The always-on part owns the private-content tree scan and every repository
# rule, the two secret-isolation rules included (#3119 M5).
for repo_rule in \
    'scripts/ci/release/check-mirror-content.sh --tree' \
    'scripts/ci/verify/check-rust-toolchain.sh' \
    'python3 scripts/checks/repo_checks.py ses-email-isolation' \
    'python3 scripts/checks/repo_checks.py turnstile-access-projection --self-test'; do
  grep -qxF "  $repo_rule" <(policy_function run_repo_rules) || {
    echo "repository rules do not run $repo_rule" >&2
    exit 1
  }
done
if policy_function run_ci_script_tests | grep -qF 'scripts/checks/repo_checks.py '; then
  echo 'a repository rule runs only with the CI-script tests' >&2
  exit 1
fi
[ "$(policy_function run_policy_part | grep -E '^    policy-')" = "$(printf '    %s\n' \
    'policy-shell) run_shell_policy ;;' \
    'policy-repo-rules) run_repo_rules ;;' \
    'policy-ci-script-tests) run_ci_script_tests ;;' \
    'policy-planner-tests) scripts/ci/plan/test.sh ;;')" ] || {
  echo 'policy parts are not exactly ShellCheck, repository rules, CI-script tests and the planner suite' >&2
  exit 1
}
grep -qxF '    [ "$part" = policy-shell ] || parts+=("$part")' <(policy_function run_policy_core) \
  && grep -qxF '  done < <(policy_parts)' <(policy_function run_policy_core) || {
  echo 'policy core does not run the listed parts other than ShellCheck' >&2
  exit 1
}
# CI's policy core runs its parts side by side and fails when either fails,
# including a failure in the middle of a part. The repository rules here pass
# only if the CI-script tests start while they run, so a serial aggregate fails
# this fixture. ShellCheck is its own job and never runs in policy core. A
# failed part stops the other at once (#3013): "slow" repository rules would
# run for a minute. "instant" parts both end before policy core waits for
# either (main run 22806 lost such a part to a reaped job).
policy_core_fixture() {
  local dir="$1" parts="$2" one="$3" two="$4"
  bash -c '
    set -euo pipefail
    dir="$1" listed="$3" one_mode="$4" two_mode="$5"
    eval "$2"
    policy_parts() { tr " " "\n" <<<"$listed"; }
    run_policy_part() {
      case "$1" in
        policy-shell) echo shell-ran-in-core ;;
        policy-repo-rules) (
          if [[ " $listed " == *" policy-ci-script-tests "* && "$one_mode" != instant ]]; then
            for _ in $(seq 1 100); do
              [ -e "$dir/two-started" ] && break
              sleep 0.05
            done
            [ -e "$dir/two-started" ]
          fi
          [ "$one_mode" != slow ] || sleep 60
          [ "$one_mode" != fail ] || false
          echo one-finished
        ) ;;
        policy-ci-script-tests) (
          touch "$dir/two-started"
          [ "$two_mode" = pass ] || false
          echo two-finished
        ) ;;
      esac
    }
    run_policy_core
  ' policy-core-fixture "$dir" "$(cat "$ROOT/scripts/ci/verify/side-by-side.sh"; policy_function run_policy_core)" \
    "$parts" "$one" "$two"
}
for policy_core_case in \
    'policy-shell policy-repo-rules policy-ci-script-tests:pass:pass:0' \
    'policy-repo-rules policy-ci-script-tests:fail:pass:1' \
    'policy-repo-rules policy-ci-script-tests:pass:fail:1' \
    'policy-repo-rules policy-ci-script-tests:fail:fail:1' \
    'policy-shell policy-repo-rules:pass:pass:0' \
    'policy-repo-rules:fail:pass:1' \
    'policy-repo-rules policy-ci-script-tests:slow:fail:1' \
    'policy-repo-rules policy-ci-script-tests:instant:pass:0'; do
  IFS=: read -r policy_listed policy_one policy_two policy_expected <<<"$policy_core_case"
  policy_core_dir="$(mktemp -d "$TMP/policy-core.XXXXXX")"
  policy_core_status=0
  policy_core_started=$SECONDS
  policy_core_output="$(policy_core_fixture "$policy_core_dir" "$policy_listed" \
    "$policy_one" "$policy_two" 2>&1)" || policy_core_status=$?
  if [ "$policy_one" = slow ]; then
    if [ "$((SECONDS - policy_core_started))" -ge 30 ] \
        || grep -qx one-finished <<<"$policy_core_output" \
        || ! grep -qx '=== policy-repo-rules stopped, when policy core failed ===' <<<"$policy_core_output"; then
      echo "a failed policy core part did not stop the other part: $policy_core_output" >&2
      exit 1
    fi
  fi
  if grep -qx shell-ran-in-core <<<"$policy_core_output"; then
    echo 'policy core ran ShellCheck, which is its own job' >&2
    exit 1
  fi
  if [[ " $policy_listed " != *' policy-ci-script-tests '* ]] \
      && grep -qx two-finished <<<"$policy_core_output"; then
    echo 'policy core ran CI-script tests the selection did not list' >&2
    exit 1
  fi
  if [ "$policy_expected" = 0 ]; then
    [ "$policy_core_status" -eq 0 ] \
      && grep -qx one-finished <<<"$policy_core_output" || {
      echo "policy core did not run its parts side by side: $policy_core_output" >&2
      exit 1
    }
    if [[ " $policy_listed " == *' policy-ci-script-tests '* ]] \
        && ! grep -qx two-finished <<<"$policy_core_output"; then
      echo "policy core skipped its listed CI-script tests: $policy_core_output" >&2
      exit 1
    fi
  else
    [ "$policy_core_status" -ne 0 ] || {
      echo "policy core passed with part one $policy_one and part two $policy_two" >&2
      exit 1
    }
    if [ "$policy_one" = fail ] && grep -qx one-finished <<<"$policy_core_output"; then
      echo 'a failed policy core part kept running past its failing step' >&2
      exit 1
    fi
    if [ "$policy_two" = fail ] && grep -qx two-finished <<<"$policy_core_output"; then
      echo 'a failed policy core part kept running past its failing step' >&2
      exit 1
    fi
  fi
done
grep -qxF '  for part in $(policy_parts); do' <(policy_function run_policy) \
  && grep -qxF '    run_policy_part "$part"' <(policy_function run_policy) || {
  echo 'the policy family does not run the listed policy parts' >&2
  exit 1
}
# A selector that predates a part's omission marker keeps that part.
for selection_and_parts in \
    '|valid:v3|policy|policy_shell_omittable|complete|=policy-repo-rules policy-ci-script-tests' \
    '|valid:v3|policy|policy_shell|policy_shell_omittable|complete|=policy-shell policy-repo-rules policy-ci-script-tests' \
    '|valid:v3|policy|complete|=policy-shell policy-repo-rules policy-ci-script-tests' \
    '|valid:v3|ci_script_tests_omittable|policy|policy_shell_omittable|complete|=policy-repo-rules' \
    '|valid:v3|ci_script_tests|ci_script_tests_omittable|policy|policy_shell_omittable|complete|=policy-repo-rules policy-ci-script-tests' \
    '|valid:v3|ci_script_tests_omittable|policy|policy_shell|policy_shell_omittable|complete|=policy-shell policy-repo-rules' \
    '|valid:v3|ci_plan_tests|ci_plan_tests_omittable|ci_script_tests_omittable|policy|policy_shell_omittable|complete|=policy-repo-rules policy-planner-tests' \
    '|valid:v3|ci_plan_tests_omittable|ci_script_tests_omittable|policy|policy_shell_omittable|complete|=policy-repo-rules'; do
  listed_parts="$(VERIFICATION_SELECTION="${selection_and_parts%%=*}" "$product_runner" policy-parts | paste -sd' ')"
  [ "$listed_parts" = "${selection_and_parts#*=}" ] || {
    echo "policy parts for ${selection_and_parts%%=*} are: ${listed_parts}" >&2
    exit 1
  }
done
# The Tooling job runs its selected families side by side in one step
# (run-product-verification.sh tooling), each under the condition its own
# workflow step had: ShellCheck on policy_shell, or policy without
# policy_shell_omittable; every other family only on its own token.
for selection_and_parts in \
    '|valid:v3|complete|=' \
    '|valid:v3|policy|complete|=policy-shell' \
    '|valid:v3|policy|policy_shell_omittable|complete|=' \
    '|valid:v3|policy|policy_shell|policy_shell_omittable|complete|=policy-shell' \
    '|valid:v3|policy_shell|complete|=policy-shell' \
    '|valid:v3|confidential_script_tests|complete|=confidential-script-tests' \
    '|valid:v3|dev_smoke_script_tests|complete|=dev-smoke-script-tests' \
    '|valid:v3|release|complete|=release' \
    '|valid:v3|deploy|complete|=deploy' \
    '|valid:v3|workspace_agents|complete|=workspace-agents' \
    '|valid:v3|security|security_js|complete|=security' \
    '|valid:v3|edge_kind|kind_tools|complete|=edge' \
    '|valid:v3|confidential_script_tests|deploy|dev_smoke_script_tests|edge_kind|policy|policy_shell|policy_shell_omittable|release|security|workspace_agents|complete|=policy-shell confidential-script-tests dev-smoke-script-tests release deploy workspace-agents security edge'; do
  listed_parts="$(VERIFICATION_SELECTION="${selection_and_parts%%=*}" "$product_runner" tooling-parts | paste -sd' ')"
  [ "$listed_parts" = "${selection_and_parts#*=}" ] || {
    echo "tooling families for ${selection_and_parts%%=*} are: ${listed_parts}" >&2
    exit 1
  }
done
# Each family runs in its own runner process with the environment its step
# gave it: only Security, Edge and Deploy read the trusted selection, only
# ShellCheck the base. ShellCheck runs first, alone (its full analysis holds most of a
# medium guest's memory); the others run side by side, at most half the CPU
# share at once and each with half the share of its own tests, longest first.
# A failed family fails the job.
tooling_fixture() {
  local root="$1" selection="$2"
  mkdir -p "$root/scripts/ci/verify"
  cat >"$root/scripts/ci/verify/run-product-verification.sh" <<'SH'
#!/usr/bin/env bash
printf '%s selection=%s base=%s jobs=%s\n' "$1" "${VERIFICATION_SELECTION-unset}" \
  "${CODEWIRE_SHELL_POLICY_BASE-unset}" "${VERIFICATION_TEST_JOBS-unset}" >"$TOOLING_RECORDS/$1"
# Mark this family running and count the running ones in one locked step,
# so two families that start together cannot both count before either marks.
{ flock 9; touch "$TOOLING_RECORDS/$1.running"
  printf 'start %s %s\n' "$1" "$(find "$TOOLING_RECORDS" -name '*.running' | wc -l)" >&9; } \
  9>>"$TOOLING_RECORDS/events"
sleep 0.3
rm -f "$TOOLING_RECORDS/$1.running"
{ flock 9; printf 'end %s\n' "$1" >&9; } 9>>"$TOOLING_RECORDS/events"
[ "$1" != "${TOOLING_FAIL:-}" ]
SH
  chmod 0755 "$root/scripts/ci/verify/run-product-verification.sh"
  mkdir "$root/records"
  local side_by_side="$ROOT/scripts/ci/verify/side-by-side.sh" functions
  functions="$(policy_function tooling_parts; policy_function run_tooling_family; policy_function run_tooling)"
  ROOT="$root" SELECTION="$selection" TOOLING_RECORDS="$root/records" bash -c '
    set -euo pipefail
    selected() { [[ "$SELECTION" == *"|$1|"* ]]; }
    source "$1"
    eval "$2"
    run_tooling
  ' tooling-fixture "$side_by_side" "$functions"
}
tooling_selection='|valid:v3|confidential_script_tests|deploy|edge_kind|policy|release|security|complete|'
tooling_root="$(mktemp -d "$TMP/tooling.XXXXXX")"
tooling_output="$(unset VERIFICATION_TEST_JOBS; CODEWIRE_SHELL_POLICY_BASE=0123abcd CODEWIRE_CI_CPU_SHARE=4 \
  tooling_fixture "$tooling_root" "$tooling_selection" 2>&1)" || {
  echo "tooling families failed: $tooling_output" >&2
  exit 1
}
[ "$(cat "$tooling_root/records/policy-shell" "$tooling_root/records/release" \
    "$tooling_root/records/deploy" "$tooling_root/records/security" "$tooling_root/records/edge")" = \
  "$(printf '%s\n' 'policy-shell selection=unset base=0123abcd jobs=2' 'release selection=unset base=unset jobs=2' \
    "deploy selection=$tooling_selection base=unset jobs=2" "security selection=$tooling_selection base=unset jobs=2" \
    "edge selection=$tooling_selection base=unset jobs=2")" ] || {
  echo 'a tooling family did not keep its own step environment and half the CPU share of jobs' >&2
  exit 1
}
# ShellCheck started and ended alone; with a share of 4, at most two others
# then ran at once and two did (each start counts itself); the longest
# families started first.
tooling_events="$(cat "$tooling_root/records/events")"
[ "$(sed -n '1,2p' <<<"$tooling_events")" = "$(printf '%s\n' 'start policy-shell 1' 'end policy-shell')" ] || {
  echo "ShellCheck did not run alone before the other tooling families: $tooling_events" >&2
  exit 1
}
[ "$(awk '$1 == "start" && $3 > 2' <<<"$tooling_events")" = '' ] \
  && [ -n "$(awk '$1 == "start" && $3 == 2' <<<"$tooling_events")" ] || {
  echo "the other tooling families did not run two at a time: $tooling_events" >&2
  exit 1
}
[ "$(awk '$1 == "start" { print $2 }' <<<"$tooling_events" | sed -n '2,3p' | LC_ALL=C sort | paste -sd' ')" = 'deploy edge' ] || {
  echo "the longest tooling families did not start first: $tooling_events" >&2
  exit 1
}
tooling_root="$(mktemp -d "$TMP/tooling.XXXXXX")"
if (unset VERIFICATION_TEST_JOBS; CODEWIRE_CI_CPU_SHARE=4 TOOLING_FAIL=deploy \
    tooling_fixture "$tooling_root" "$tooling_selection") >/dev/null 2>&1; then
  echo 'a failed tooling family passed the Tooling job' >&2
  exit 1
fi
tooling_root="$(mktemp -d "$TMP/tooling.XXXXXX")"
if (unset VERIFICATION_TEST_JOBS; CODEWIRE_CI_CPU_SHARE=4 TOOLING_FAIL=policy-shell \
    tooling_fixture "$tooling_root" "$tooling_selection") >/dev/null 2>&1 \
    || [ -e "$tooling_root/records/deploy" ]; then
  echo 'a failed ShellCheck did not stop the Tooling job before the other families' >&2
  exit 1
fi
# The artifact planner's suite (#3119 L3) runs as a policy part only when the
# selector names it; Deploy runs it only for a selection from a selector that
# cannot say (no ci_plan_tests_omittable), as before, so it never runs twice
# and is never dropped by an older selector.
deploy_planner_fixture() {
  SELECTION="$1" bash -c '
    set -euo pipefail
    selected() { [[ "$SELECTION" == *"|$1|"* ]]; }
    eval "$(cat)"
    cd "$(mktemp -d)"
    mkdir -p scripts/ci/tests scripts/ci/plan
    for stub in scripts/ci/tests/test-install-temporal.sh scripts/ci/plan/test.sh; do
      printf "#!/usr/bin/env bash\necho %s\n" "${stub##*/}" > "$stub"
      chmod +x "$stub"
    done
    printf "#!/usr/bin/env bash\nexit 1\n" > scripts/ci/tests/test-deploy-dev.sh
    chmod +x scripts/ci/tests/test-deploy-dev.sh
    # The failing Dev deploy test stub stops the family after the planner.
    run_deploy
  ' <<<"$(policy_function run_deploy)" 2>/dev/null
}
[ "$(deploy_planner_fixture '|valid:v3|deploy|complete|' | paste -sd' ')" = 'test-install-temporal.sh test.sh' ] || {
  echo 'Deploy dropped the planner suite for a selection from an older selector' >&2
  exit 1
}
for planner_selection in \
    '|valid:v3|ci_plan_tests_omittable|deploy|policy|complete|' \
    '|valid:v3|ci_plan_tests|ci_plan_tests_omittable|deploy|policy|complete|'; do
  [ "$(deploy_planner_fixture "$planner_selection" | paste -sd' ')" = 'test-install-temporal.sh' ] || {
    echo "Deploy ran the planner suite for $planner_selection, whose policy part owns it" >&2
    exit 1
  }
done
# Composed over real selections: the planner's suite runs exactly once
# wherever one of its inputs changes or a selection without policy runs
# Deploy, and nowhere else. Policy runs it when the Policy job runs and lists
# the part; Deploy runs it when Tooling lists Deploy and Deploy, which gets
# the trusted selection (the tooling fixture above), cannot see that Policy
# owns it. Before, Deploy never got the selection, so a main push ran the
# suite in both jobs.
planner_suite_runs() {
  local selection="$1" runs=0 policy tooling deploy
  policy="$(VERIFICATION_SELECTION="$selection" "$product_runner" policy-parts)"
  tooling="$(VERIFICATION_SELECTION="$selection" "$product_runner" tooling-parts)"
  # The fixture's Deploy stops at its failing stub after the planner step.
  deploy="$(deploy_planner_fixture "$selection" || true)"
  if [[ "$selection" == *'|policy|'* ]] && grep -qx policy-planner-tests <<<"$policy"; then
    runs=$((runs + 1))
  fi
  if grep -qx deploy <<<"$tooling" && grep -qx test.sh <<<"$deploy"; then
    runs=$((runs + 1))
  fi
  printf '%s\n' "$runs"
}
planner_once_case() {
  local name="$1" want="$2" selection="$3" runs
  [[ "$selection" == '|valid:v3|'*'|complete|' ]] || {
    echo "planner suite: $name produced no selection: $selection" >&2
    exit 1
  }
  runs="$(planner_suite_runs "$selection")"
  [ "$runs" = "$want" ] || {
    echo "planner suite: $name runs it $runs times, not $want: $selection" >&2
    exit 1
  }
}
planner_paths_selection() {
  local event="$1" paths="$TMP/planner-once.$BASHPID.paths" ref=refs/heads/main
  shift
  [ "$event" = push ] || ref=refs/pull/3119/head
  printf '%s\n' "$@" > "$paths"
  selection_value "$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH PATH="$EDGELESS_CARGO:$PATH" \
    GITHUB_EVENT_NAME="$event" GITHUB_REF="$ref" KIND_E2E_OPT_IN=false "$SELECTOR" "$paths")"
}
planner_dispatch_selection() {
  selection_value "$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH GITHUB_EVENT_NAME=workflow_dispatch \
    VERIFICATION_REQUEST="$1" "$SELECTOR")"
}
for planner_event in push pull_request; do
  for planner_once in \
      '1 scripts/ci/plan/planner.py' \
      '1 Cargo.lock' \
      '1 .gitea/workflows/deploy-dev.yaml' \
      '1 scripts/ci/plan/planner.py deployments/k8s/coordinator/deployment.yaml' \
      '1 Cargo.lock deployments/k8s/coordinator/deployment.yaml' \
      '0 deployments/k8s/coordinator/deployment.yaml' \
      '0 crates/codewire-idp/src/lib.rs' \
      '0 docs/dev/AGENT-WORKFLOW.md'; do
    read -r planner_want planner_paths <<<"$planner_once"
    # shellcheck disable=SC2086 # One case's paths, split on spaces.
    planner_once_case "$planner_event $planner_paths" "$planner_want" \
      "$(planner_paths_selection "$planner_event" $planner_paths)"
  done
done
# The deploy-only case is the saving: it selects Deploy and no planner input.
[[ "$(planner_paths_selection push deployments/k8s/coordinator/deployment.yaml)" == *'|deploy|'* ]] || {
  echo 'planner suite: the deploy-only fixture path no longer selects Deploy' >&2
  exit 1
}
for planner_request in policy all deploy; do
  planner_once_case "dispatch $planner_request" 1 "$(planner_dispatch_selection "$planner_request")"
done
for planner_request in release edge_kind rust; do
  planner_once_case "dispatch $planner_request" 0 "$(planner_dispatch_selection "$planner_request")"
done
planner_once_case 'release tag' 1 "$(selection_value "$(env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH \
  GITHUB_EVENT_NAME=push GITHUB_REF=refs/tags/v0.4.1 "$SELECTOR")")"
# The repository checks' two slowest self-tests (#3119 L1) run when the
# selector names them or cannot say; their checks always run.
for repo_check in permanent-raw-surface epoch-material-cache-owner; do
  grep -qxF "  python3 scripts/checks/repo_checks.py $repo_check \$repo_check_self_test" \
    <(policy_function run_repo_rules) || {
    echo "repository rules do not run $repo_check with its self-test decision" >&2
    exit 1
  }
done
grep -qxF '  repo_check_self_test="$(repo_check_self_test_flag)"' <(policy_function run_repo_rules) || {
  echo 'repository rules do not read the self-test decision' >&2
  exit 1
}
for selection_and_flag in \
    '|valid:v3|policy|complete|=--self-test' \
    '|valid:v3|policy|repo_check_self_tests|repo_check_self_tests_omittable|complete|=--self-test' \
    '|valid:v3|policy|repo_check_self_tests_omittable|complete|='; do
  self_test_flag="$(SELECTION="${selection_and_flag%%=*}" bash -c '
    selected() { [[ "$SELECTION" == *"|$1|"* ]]; }
    eval "$(cat)"
    repo_check_self_test_flag
  ' <<<"$(policy_function repo_check_self_test_flag)")"
  [ "$self_test_flag" = "${selection_and_flag#*=}" ] || {
    echo "repository check self-test flag for ${selection_and_flag%%=*} is '${self_test_flag}'" >&2
    exit 1
  }
done
# Edge runs the Kind tool tests only when the selection names them, or when
# an older trusted selector cannot say (#3119 R8).
edge_family_fixture() {
  SELECTION="$1" bash -c '
    set -euo pipefail
    selected() { [[ "$SELECTION" == *"|$1|"* ]]; }
    run_edge() { echo edge; }
    run_kind_tools() { echo kind-tools; }
    eval "$1"
    eval "$2"
    run_edge_family
  ' edge-family-fixture "$(policy_function kind_tools_selected)" \
    "$(policy_function run_edge_family)"
}
[ "$(edge_family_fixture '|valid:v3|edge_kind|complete|')" = $'edge\nkind-tools' ] || {
  echo 'Edge from an older trusted selector skipped the Kind tool tests' >&2
  exit 1
}
[ "$(edge_family_fixture '|valid:v3|edge_kind|kind_tools|kind_tools_omittable|complete|')" \
    = $'edge\nkind-tools' ] || {
  echo 'Edge skipped the selected Kind tool tests' >&2
  exit 1
}
[ "$(edge_family_fixture '|valid:v3|edge_kind|kind_tools_omittable|complete|')" \
    = $'edge\nKind tool tests: not selected; no Kind tool or input they read changed' ] || {
  echo 'Edge ran Kind tool tests the selection omitted' >&2
  exit 1
}
grep -qF '"$PRODUCT_RUNNER" policy-parts' "$ROOT/scripts/dev/preflight.sh" || {
  echo 'local merge qualification does not take policy parts from the product runner' >&2
  exit 1
}
for policy_owner in \
    'run_verification_shell_syntax' \
    'scripts/ci/tests/test-rust-owned-fixtures.sh' \
    'scripts/ci/tests/test-dashboard-image-network-probe.sh' \
    'scripts/ci/tests/test-admin-proto-boundary.sh' \
    'scripts/checks/repo_checks.py license-map' \
    'scripts/checks/repo_checks.py permanent-raw-surface $repo_check_self_test' \
    'scripts/checks/repo_checks.py design-tokens --self-test' \
    'scripts/checks/repo_checks.py epoch-material-cache-owner $repo_check_self_test' \
    'scripts/checks/repo_checks.py rust-validation-source' \
    'scripts/checks/repo_checks.py retired-reference-source' \
    'scripts/checks/repo_checks.py go-source-classification'; do
  if [ "$(grep -cF "$policy_owner" "$shared_policy_core")" -ne 1 ]; then
    echo "shared policy core must own exactly one $policy_owner" >&2
    exit 1
  fi
done
if grep -qF -- '--cli-dependencies' "$shared_policy_core"; then
  echo 'shared Policy must not resolve the CLI dependency graph' >&2
  exit 1
fi
desktop_package_args="$TMP/desktop-package-args.sh"
# The lightweight policy lane must not resolve Rust dependencies. Exercise the
# actual authority guard with a Cargo stub, then the actual Rust dispatch body
# with terminal package commands so this fixture cannot launch a nested build.
primitive_probe="$TMP/primitive-routing"
mkdir -p "$primitive_probe/bin"
cat > "$primitive_probe/bin/cargo" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$PRIMITIVE_CARGO_LOG"
if [[ ( "$1" == nextest || "$1" == clippy ) && -n "${PRIMITIVE_BATCH_LOG:-}" ]]; then
  # Each archive or clippy batch's folder, and when it starts and ends.
  printf 'start %s\n' "${CARGO_TARGET_DIR:-unset}" >> "$PRIMITIVE_BATCH_LOG"
  sleep 2
  printf 'end %s\n' "${CARGO_TARGET_DIR:-unset}" >> "$PRIMITIVE_BATCH_LOG"
fi
if [[ "${PRIMITIVE_CARGO_FAIL:-}" == all || "${PRIMITIVE_CARGO_FAIL:-}" == "$1" ]]; then
  exit 86
fi
if [[ "$1" == tree ]]; then
  if [[ " $* " == *' -p codewire-cli-bin '* ]]; then
    case "${PRIMITIVE_CLI_GRAPH:-allowed}" in
      allowed) printf 'codewire-cli-bin v0.0.0\ncodewire-proto v0.0.0\n' ;;
      forbidden) printf 'codewire-cli-bin v0.0.0\ncodewire-admin-proto v0.0.0\n' ;;
      missing_root) printf 'codewire-proto v0.0.0\n' ;;
      *) exit 87 ;;
    esac
  elif [[ " $* " == *' -p codewire-credential-service '* ]]; then
    printf 'codewire-credential-service v0.0.0|\n'
    printf 'codewire-credential-broker v0.0.0|%s\n' "${PRIMITIVE_SERVICE_FEATURES-platform}"
    printf 'codewire-protected-store v0.0.0|%s\n' "${PRIMITIVE_SERVICE_FEATURES-platform}"
  else
    printf 'codewire-protected-store v0.0.0|%s\n' "${PRIMITIVE_GRAPH_FEATURES-platform}"
  fi
fi
SH
chmod +x "$primitive_probe/bin/cargo"
primitive_cargo_stub="$primitive_probe/bin/cargo"
primitive_cargo_command="$(PATH="$primitive_probe/bin:$PATH" bash -c 'command -v cargo')"
[[ -x "$primitive_cargo_stub" && "$primitive_cargo_command" == "$primitive_cargo_stub" ]] || {
  echo 'primitive routing requires an executable TMPDIR and must resolve only its Cargo stub' >&2
  printf 'expected %s; resolved %s\n' "$primitive_cargo_stub" "$primitive_cargo_command" >&2
  exit 1
}
primitive_guard="$ROOT/scripts/ci/tests/test-openbao-only-secret-authority.sh"
primitive_guard_without_cargo() {
  local status
  : > "$primitive_probe/default.log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_LOG="$primitive_probe/default.log" \
    PRIMITIVE_CARGO_FAIL=all "$primitive_guard" > "$primitive_probe/default.out" 2>&1 || {
    status=$?
    cat "$primitive_probe/default.out" >&2
    exit "$status"
  }
  [[ ! -s "$primitive_probe/default.log" ]] || {
    echo 'default authority policy must not invoke Cargo' >&2
    exit 1
  }
}
defer_slow_check primitive_guard_without_cargo
admin_guard="$ROOT/scripts/ci/tests/test-admin-proto-boundary.sh"
admin_guard_without_cargo() {
  : > "$primitive_probe/admin-default.log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_LOG="$primitive_probe/admin-default.log" \
    PRIMITIVE_CARGO_FAIL=all "$admin_guard" > "$primitive_probe/admin-default.out" 2>&1
  [[ ! -s "$primitive_probe/admin-default.log" ]] || {
    echo 'default administrator boundary Policy must not invoke Cargo' >&2
    exit 1
  }
  grep -qF 'static customer and administrator contract boundaries passed' \
    "$primitive_probe/admin-default.out"
}
defer_slow_check admin_guard_without_cargo

# Exercise every existing source/descriptor assertion against isolated copies.
# The guard is unchanged, and even its failure cases must never invoke Cargo.
admin_fixture="$primitive_probe/admin-static"
mkdir -p "$admin_fixture/scripts/ci/tests" \
  "$admin_fixture/crates/codewire-proto/src" \
  "$admin_fixture/crates/codewire-proto/tests" \
  "$admin_fixture/crates/codewire-admin-proto/src" \
  "$admin_fixture/crates/codewire-admin-proto/tests"
cp "$admin_guard" "$admin_fixture/scripts/ci/tests/test-admin-proto-boundary.sh"
run_admin_static_negative() {
  local name="$1" path="$2" before="$3" after="$4" error="$5" status=0
  local input
  for input in crates/codewire-proto/build.rs crates/codewire-admin-proto/build.rs \
      crates/codewire-proto/src/lib.rs crates/codewire-proto/tests/contract.rs \
      crates/codewire-admin-proto/src/lib.rs crates/codewire-admin-proto/tests/contract.rs; do
    cp "$ROOT/$input" "$admin_fixture/$input"
  done
  python3 - "$admin_fixture/$path" "$before" "$after" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
before, after = (value.encode() for value in sys.argv[2:])
data = path.read_bytes()
if before:
    assert before in data, "static boundary fixture mutation no longer applies"
    data = data.replace(before, after)
else:
    data += after
path.write_bytes(data)
PY
  : > "$primitive_probe/admin-$name.log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_LOG="$primitive_probe/admin-$name.log" \
    PRIMITIVE_CARGO_FAIL=all "$admin_fixture/scripts/ci/tests/test-admin-proto-boundary.sh" \
    > "$primitive_probe/admin-$name.out" 2>&1 || status=$?
  [[ "$status" == 1 && ! -s "$primitive_probe/admin-$name.log" ]] || {
    echo "$name: static administrator boundary did not fail without Cargo ($status)" >&2
    exit 1
  }
  grep -qF "$error" "$primitive_probe/admin-$name.out"
  if grep -qF 'boundaries passed' "$primitive_probe/admin-$name.out"; then
    echo "$name: static administrator boundary printed success after failure" >&2
    exit 1
  fi
}
run_admin_static_negative customer_build crates/codewire-proto/build.rs \
  '' 'codewire/admin/v1/admin.proto' \
  'customer descriptor build includes a global-administrator proto'
run_admin_static_negative admin_build_service crates/codewire-admin-proto/build.rs \
  'codewire/admin/v1/admin.proto' 'removed.proto' 'admin descriptor omits AdminService'
run_admin_static_negative admin_build_billing crates/codewire-admin-proto/build.rs \
  'codewire/admin/v1/billing_catalog.proto' 'removed.proto' \
  'admin descriptor omits BillingCatalogService'
run_admin_static_negative admin_build_descriptor crates/codewire-admin-proto/build.rs \
  'codewire_admin_descriptor.bin' 'removed.bin' \
  'admin crate lacks a distinct descriptor set'
run_admin_static_negative customer_build_guard crates/codewire-proto/build.rs \
  'starts_with("codewire/admin/")' 'starts_with("codewire/removed/")' \
  'customer descriptor build no longer refuses an imported administrator proto'
run_admin_static_negative customer_set_test crates/codewire-proto/tests/contract.rs \
  'the_customer_descriptor_set_holds_no_administrator_contract' 'removed_test' \
  'customer contract crate no longer tests its built descriptor set'
run_admin_static_negative admin_set_test crates/codewire-admin-proto/tests/contract.rs \
  'the_administrator_descriptor_set_holds_both_administrator_services' 'removed_test' \
  'administrator contract crate no longer tests its built descriptor set'

primitive_rust_body="$primitive_probe/run-rust.sh"
awk '
  /^(rust_shard|run_rust|check_shard_stage|shard_stage|shard_test|run_shard_archive|extract_shard_archive|shard_archive_root|shard_archive_batch|build_shard_archive_batches|queue_feature_check_batch|run_feature_check_batches)\(\) \{/ { capture = 1 }
  capture { print }
  capture && /^}$/ { capture = 0 }
' "$ROOT/scripts/ci/verify/run-product-verification.sh" > "$primitive_rust_body"
if ! grep -q '^rust_shard() {' "$primitive_rust_body" \
    || ! grep -q '^run_rust() {' "$primitive_rust_body"; then
  echo 'primitive Rust dispatch must capture rust_shard and run_rust' >&2
  exit 1
fi
cat > "$primitive_probe/dispatch.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ -x "$PRIMITIVE_CARGO_STUB" && "$(command -v cargo)" == "$PRIMITIVE_CARGO_STUB" ]] || {
  echo 'primitive Rust dispatch must resolve only its Cargo stub' >&2
  type -a cargo >&2
  exit 1
}
selected() { [[ "$SELECTION" == *"|$1|"* ]]; }
has_root_rust_selection() { return 0; }
RUST_SHARD_STAGE="${RUST_SHARD_STAGE:-all}"
run_rust_packages() { printf '%s\n' "$*" > "$PRIMITIVE_PACKAGE_LOG"; }
# The namespaced and stock-gh steps are traced by
# test-cargo-target-runner-failures.sh; routing here does not run them.
# Each counts as the one test step it runs, unless the step is made to run
# none (as the host-interface refusal does where no network namespace can be
# made).
run_host_interface_refusal() {
  [[ -n "${PRIMITIVE_STEP_RUNS_NOTHING:-}" ]] || SHARD_TESTS=$(( ${SHARD_TESTS:-0} + 1 ))
}
run_daemon_stock_gh() {
  [[ -n "${PRIMITIVE_STEP_RUNS_NOTHING:-}" ]] || SHARD_TESTS=$(( ${SHARD_TESTS:-0} + 1 ))
}
python3() {
  if [[ -n "${PRIMITIVE_PYTHON_PASSES:-}" && "$*" == '-B scripts/ci/tests/'* ]]; then
    return 0
  fi
  if [[ "$*" == '-B scripts/ci/tests/test-cli-host-managed.py' ]]; then
    if [[ -n "${PRIMITIVE_HOST_ROUTING_LOG:-}" ]]; then
      printf '%s\n' host-fixture >> "$PRIMITIVE_HOST_ROUTING_LOG"
    fi
    return "${PRIMITIVE_HOST_FIXTURE_EXIT:-0}"
  fi
  if [[ -n "${PRIMITIVE_HOST_ROUTING_LOG:-}" ]] \
      && [[ "$*" == '-B scripts/ci/tests/test-cli-update-mesh-endpoints.py' ]]; then
    printf '%s\n' mesh-fixture >> "$PRIMITIVE_HOST_ROUTING_LOG"
    return 0
  fi
  command python3 "$@"
}
source "$PRIMITIVE_RUST_BODY"
if [[ "${PRIMITIVE_HOST_EXPLICIT_STATUS:-false}" == true ]]; then
  status=0
  run_rust || status=$?
  if [[ "$status" == 0 ]]; then
    printf '%s\n' success-receipt >> "$PRIMITIVE_HOST_ROUTING_LOG"
  fi
  exit "$status"
fi
run_rust
SH
# The actual feature dispatcher must run this fixture once, preserve its
# failure even under explicit status capture, and omit it on unrelated shards.
run_host_fixture_routing_case() {
  local name="$1" tokens="$2" shard="$3" expected_calls="$4" fixture_exit="$5" expected_exit="$6"
  local log="$primitive_probe/host-$name.log" output="$primitive_probe/host-$name.out" status=0
  : > "$log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_STUB="$primitive_cargo_stub" \
    PRIMITIVE_CARGO_LOG="$primitive_probe/host-$name.cargo" \
    PRIMITIVE_PACKAGE_LOG="$primitive_probe/host-$name.packages" \
    PRIMITIVE_RUST_BODY="$primitive_rust_body" PRIMITIVE_HOST_ROUTING_LOG="$log" \
    PRIMITIVE_HOST_FIXTURE_EXIT="$fixture_exit" PRIMITIVE_HOST_EXPLICIT_STATUS=true \
    RUST_TRANSPORT_SHARD="$shard" SELECTION="|valid:v3|$tokens|complete|" \
    bash "$primitive_probe/dispatch.sh" > "$output" 2>&1 || status=$?
  [[ "$status" == "$expected_exit" ]] || { cat "$output" >&2; exit 1; }
  [[ "$(grep -cxF host-fixture "$log" || true)" == "$expected_calls" ]] || {
    echo "$name: host fixture routing count changed" >&2; exit 1;
  }
  if [[ "$expected_exit" != 0 ]]; then
    [[ "$(wc -l < "$log")" == "$expected_calls" ]] || {
      echo "$name: verification continued or emitted success after host fixture failure" >&2; exit 1;
    }
  else
    [[ "$(grep -cxF success-receipt "$log" || true)" == 1 ]] || exit 1
  fi
}
defer_check run_host_fixture_routing_case workspace rust_workspace features 1 0 0
defer_check run_host_fixture_routing_case cli rust_pkg_codewire_cli features 1 0 0
defer_check run_host_fixture_routing_case cli_bin rust_pkg_codewire_cli_bin features 1 0 0
defer_check run_host_fixture_routing_case combined 'rust_pkg_codewire_cli|rust_pkg_codewire_cli_bin' features 1 0 0
# A package the features shard has no test for: its job is not dispatched,
# and run anyway it fails for testing nothing (#4405), without the fixture.
defer_check run_host_fixture_routing_case unrelated rust_pkg_codewire_client features 0 0 1
defer_check run_host_fixture_routing_case packages rust_pkg_codewire_cli packages 0 0 0
defer_check run_host_fixture_routing_case local_vmm rust_pkg_codewire_cli local-vmm 0 0 0
defer_check run_host_fixture_routing_case refused rust_pkg_codewire_cli features 1 79 79
run_primitive_rust_case() {
  local name="$1" token="$2" graph="$3" platform="$4" fail="${5:-}" features="${6:-platform}"
  local log="$primitive_probe/$name.log" status=0 graph_count cli_count clippy_count test_count
  : > "$log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_LOG="$log" \
    PRIMITIVE_CARGO_STUB="$primitive_cargo_stub" \
    PRIMITIVE_PACKAGE_LOG="$primitive_probe/$name.packages" \
    PRIMITIVE_RUST_BODY="$primitive_rust_body" PRIMITIVE_CARGO_FAIL="$fail" \
    PRIMITIVE_GRAPH_FEATURES="$features" SELECTION="|valid:v3|$token|complete|" \
    bash -x "$primitive_probe/dispatch.sh" > "$primitive_probe/$name.out" 2>&1 || status=$?
  if [[ -n "$fail" ]]; then
    [[ "$status" == 86 ]] || { echo "$name: lost Cargo failure ($status)" >&2; exit 1; }
  elif [[ "$features" == *platform-test-support* ]]; then
    [[ "$status" == 1 ]] || { echo "$name: accepted synthetic production provider" >&2; exit 1; }
  else
    [[ "$status" == 0 ]] || { cat "$primitive_probe/$name.out" >&2; exit 1; }
  fi
  grep -qxF rust_pkg_ "$primitive_probe/$name.packages"
  graph_count="$(grep -c '^tree --locked -p codewire-orchestration --edges normal,build ' "$log" || true)"
  cli_count="$(grep -cxF 'tree --locked -p codewire-cli-bin --prefix none' "$log" || true)"
  if [[ "$token" == rust_workspace ]]; then
    [[ "$cli_count" == 1 ]] || { echo "$name: missing or duplicate CLI graph" >&2; exit 1; }
  else
    [[ "$cli_count" == 0 ]] || { echo "$name: unrelated CLI graph selected" >&2; exit 1; }
  fi
  clippy_count="$(grep -cxF 'clippy --locked -p codewire-protected-store --features platform --all-targets -- -D warnings' "$log" || true)"
  test_count="$(grep -cxF 'test --locked -p codewire-protected-store --features platform --all-targets' "$log" || true)"
  [[ "$graph_count" == "$graph" && "$clippy_count" == "$platform" ]] || {
    echo "$name: missing or duplicate protected-store verification" >&2
    cat "$primitive_probe/$name.out" >&2
    cat "$primitive_rust_body" >&2
    cat "$log" >&2
    exit 1
  }
  if [[ "$fail" == clippy ]]; then
    [[ "$test_count" == 0 ]] || { echo "$name: ran tests after failed Clippy" >&2; exit 1; }
  else
    [[ "$test_count" == "$platform" ]] || { echo "$name: missing platform tests" >&2; exit 1; }
  fi
}
defer_check run_primitive_rust_case protected_store rust_pkg_codewire_protected_store 1 1
defer_check run_primitive_rust_case workspace rust_workspace 1 1
defer_check run_primitive_rust_case orchestration rust_pkg_codewire_orchestration 1 0
defer_check run_primitive_rust_case unrelated rust_pkg_codewire_client 0 0
defer_check run_primitive_rust_case graph_failure rust_pkg_codewire_protected_store 1 0 tree
defer_check run_primitive_rust_case forbidden_provider rust_pkg_codewire_protected_store 1 0 '' platform,platform-test-support
defer_check run_primitive_rust_case clippy_failure rust_pkg_codewire_protected_store 1 1 clippy

# In the all stage, shard_test hands everything after `--` to the test binary:
# cargo must receive the separator, or it rejects --ignored and --exact.
run_shard_test_all_stage_case() {
  local log="$primitive_probe/shard-test-all.log" out="$primitive_probe/shard-test-all.out"
  : > "$log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_LOG="$log" \
    PRIMITIVE_RUST_BODY="$primitive_rust_body" RUST_SHARD_STAGE=all \
    bash -c '
      set -euo pipefail
      source "$PRIMITIVE_RUST_BODY"
      shard_test live "--run-ignored only -E test(=a::b)" \
        -p codewire-vmm-guest-probe --lib -- --ignored --exact a::b
      shard_test plain "" -p codewire-protected-store --features platform --all-targets
    ' > "$out" 2>&1 || { cat "$out" >&2; exit 1; }
  local expected
  expected="$(printf '%s\n' \
    'test --locked -p codewire-vmm-guest-probe --lib -- --ignored --exact a::b' \
    'test --locked -p codewire-protected-store --features platform --all-targets')"
  [[ "$(cat "$log")" == "$expected" ]] || {
    echo 'shard_test all stage must pass test-binary arguments after --, and add no -- without them' >&2
    cat "$log" >&2
    exit 1
  }
}
defer_check run_shard_test_all_stage_case

# The features shard never passes silently (#4405). Its job runs only when a
# package it tests is selected, so there a stage that tested nothing fails:
# whether the selection names no such package or a selected step ran none. A
# selected step whose archive the build runner did not build fails. Building
# the archives with nothing to build is not an error (the job then does not
# run), and a full local run says so in the log and the step summary.
run_feature_graph_selection_case() {
  local name="$1" shard="$2" stage="$3" token="$4" expected_exit="$5" expected_text="$6" summarised="$7"
  shift 7
  local out="$primitive_probe/features-$name.out" summary="$primitive_probe/features-$name.summary"
  local archives="$primitive_probe/features-$name.archives" status=0
  rm -rf -- "$archives"
  mkdir -p "$archives"
  : > "$summary"
  env PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_STUB="$primitive_cargo_stub" \
    PRIMITIVE_CARGO_LOG="$primitive_probe/features-$name.cargo" \
    PRIMITIVE_PACKAGE_LOG="$primitive_probe/features-$name.packages" \
    PRIMITIVE_RUST_BODY="$primitive_rust_body" ROOT="$ROOT" PRIMITIVE_PYTHON_PASSES=1 \
    RUST_TRANSPORT_SHARD="$shard" RUST_SHARD_STAGE="$stage" RUST_SHARD_ARCHIVES="$archives" \
    GITHUB_STEP_SUMMARY="$summary" SELECTION="|valid:v3|rust|$token|complete|" "$@" \
    bash "$primitive_probe/dispatch.sh" > "$out" 2>&1 || status=$?
  [[ "$status" == "$expected_exit" ]] || {
    echo "$name: the features shard exited $status, expected $expected_exit" >&2; cat "$out" >&2; exit 1;
  }
  [[ -z "$expected_text" ]] || grep -qF -- "$expected_text" "$out" || {
    echo "$name: the features shard did not say: $expected_text" >&2; cat "$out" >&2; exit 1;
  }
  if [[ "$summarised" == yes ]]; then
    grep -qF 'no feature-graph package selected; nothing to run' "$summary" || {
      echo "$name: the step summary does not say nothing ran" >&2; exit 1;
    }
  else
    [[ ! -s "$summary" ]] || { echo "$name: claimed nothing ran: $(cat "$summary")" >&2; exit 1; }
  fi
}
feature_graph_error='::error::Rust / transport feature graphs ran no test'
# Run 46128: transport alone dispatched the job, which tested nothing and passed.
defer_check run_feature_graph_selection_case none features tests transport 1 "$feature_graph_error" no
defer_check run_feature_graph_selection_case untested_package features tests rust_pkg_codewire_client 1 \
  "$feature_graph_error" no
# A full build on the job's own runner (an archive miss) is held to the same rule.
defer_check run_feature_graph_selection_case none_built_here features all transport 1 "$feature_graph_error" no
# A selected package whose one step ran nothing fails too.
defer_check run_feature_graph_selection_case selected_ran_nothing features tests rust_pkg_codewire_daemon 1 \
  "$feature_graph_error" no PRIMITIVE_STEP_RUNS_NOTHING=1
defer_check run_feature_graph_selection_case selected_ran features tests rust_pkg_codewire_daemon 0 '' no
defer_check run_feature_graph_selection_case empty_archive features tests rust_pkg_codewire_protected_store 1 \
  'no protected-store-platform test archive' no
defer_check run_feature_graph_selection_case nothing_to_build features archives transport 0 '' yes
defer_check run_feature_graph_selection_case local_full_run all all transport 0 \
  'no feature-graph package selected; nothing to run' yes

# The features archives build in batches at once, each in its own folder
# (#5146): the leg's own, batch-credential-broker, batch-server-core and
# batch-cli-bin; a failed batch fails the stage.
run_feature_archive_batches_case() {
  local log="$primitive_probe/features-batches.cargo" batches="$primitive_probe/features-batches.times"
  local target="$primitive_probe/features-target" key folder
  : > "$log"; : > "$batches"
  run_feature_graph_selection_case batches features archives rust_workspace 0 '' no \
    CARGO_TARGET_DIR="$target" PRIMITIVE_BATCH_LOG="$batches"
  for key in protected-store-platform credential-broker-platform server-core-kubernetes-identity \
      credential-service-enrollment client-ffi-swift-bindings; do
    grep -qF -- "--archive-file $primitive_probe/features-batches.archives/$key.tar.zst" \
      "$primitive_probe/features-batches.cargo" || { echo "features batches: no archive build for $key" >&2; exit 1; }
  done
  for folder in "$target" "$target/batch-credential-broker" "$target/batch-server-core" "$target/batch-cli-bin"; do
    grep -qx "start $folder" "$batches" || { echo "features batches: nothing built in $folder" >&2; cat "$batches" >&2; exit 1; }
  done
  [[ "$(grep -c '^start ' "$batches")" == 5 ]] || { echo 'features batches: not five archive builds' >&2; exit 1; }
  # Every batch starts before any ends: they run at once.
  [[ "$(sed -n '1,4p' "$batches" | grep -c '^start ')" == 4 ]] ||
    { echo 'features batches: the batches ran one after another' >&2; cat "$batches" >&2; exit 1; }
  # Called inside `||`, as a caller may, where set -e no longer stops a batch.
  run_feature_graph_selection_case batches_fail features archives rust_workspace 1 \
    '::error::the features' no CARGO_TARGET_DIR="$target" PRIMITIVE_CARGO_FAIL=nextest \
    PRIMITIVE_HOST_EXPLICIT_STATUS=true PRIMITIVE_HOST_ROUTING_LOG="$primitive_probe/features-batches.routing"
}
defer_check run_feature_archive_batches_case

# Feature-graph checks (RUST_SHARD_STAGE=checks) run their independent clippy
# batches concurrently in bounded parallel folders, and fail cleanly on error.
run_feature_check_batches_case() {
  local batches="$primitive_probe/features-checks-batches.times"
  local target="$primitive_probe/features-checks-target" folder
  : > "$batches"
  run_feature_graph_selection_case check_batches features checks rust_workspace 0 '' no \
    CARGO_TARGET_DIR="$target" PRIMITIVE_BATCH_LOG="$batches" CODEWIRE_FEATURE_CHECK_MAX_PARALLEL=4
  for folder in "$target" "$target/batch-credential-broker" "$target/batch-server-core" "$target/batch-credential-service"; do
    grep -qx "start $folder" "$batches" || { echo "feature check batches: nothing checked in $folder" >&2; cat "$batches" >&2; exit 1; }
  done
  # Every check batch starts before any ends: they run at once.
  [[ "$(sed -n '1,4p' "$batches" | grep -c '^start ')" == 4 ]] ||
    { echo 'feature check batches: the batches ran one after another' >&2; cat "$batches" >&2; exit 1; }
  # Called inside `||`, where set -e no longer stops a subshell.
  run_feature_graph_selection_case check_batches_fail features checks rust_workspace 1 \
    '::error::the feature-graph check batch' no CARGO_TARGET_DIR="$target" PRIMITIVE_CARGO_FAIL=clippy \
    PRIMITIVE_HOST_EXPLICIT_STATUS=true PRIMITIVE_HOST_ROUTING_LOG="$primitive_probe/features-checks-batches.routing"
}
defer_check run_feature_check_batches_case

# scripts/ci/select/feature-graph-tokens, which dispatches the features job,
# names exactly the tokens whose selection gives the shard a test to run: one
# a run would miss is never dispatched, and one that tests nothing would fail.
check_feature_graph_tokens() {
  local listed tested token status out
  mkdir -p "$primitive_probe/features-token.archives"
  listed="$(grep -v '^#' "$ROOT/scripts/ci/select/feature-graph-tokens" | sort)"
  tested=''
  for token in $(sed -n '/^  rust_shard features || return 0$/,/^}$/p' "$ROOT/scripts/ci/verify/run-product-verification.sh" \
      | grep -oE 'selected [a-z_]+' | awk '{print $2}' | sort -u); do
    out="$primitive_probe/features-token-$token.out"
    status=0
    env PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_STUB="$primitive_cargo_stub" \
      PRIMITIVE_CARGO_LOG="$primitive_probe/features-token.cargo" \
      PRIMITIVE_PACKAGE_LOG="$primitive_probe/features-token.packages" \
      PRIMITIVE_RUST_BODY="$primitive_rust_body" ROOT="$ROOT" PRIMITIVE_PYTHON_PASSES=1 \
      RUST_TRANSPORT_SHARD=features RUST_SHARD_STAGE=tests RUST_SHARD_ARCHIVES="$primitive_probe/features-token.archives" \
      SELECTION="|valid:v3|rust|$token|complete|" \
      bash "$primitive_probe/dispatch.sh" > "$out" 2>&1 || status=$?
    if grep -qF 'ran no test' "$out"; then
      continue
    fi
    # A step with no archive here still means the token has a test to run.
    [[ "$status" == 0 ]] || grep -qE 'no [a-z0-9-]+ test archive' "$out" || {
      echo "feature-graph token $token: the shard failed" >&2; cat "$out" >&2; exit 1;
    }
    tested+="$token"$'\n'
  done
  [[ -n "$tested" ]] || { echo 'no token gives the features shard a test' >&2; exit 1; }
  [[ "$listed" == "$(printf '%s' "$tested" | sort)" ]] || {
    echo 'scripts/ci/select/feature-graph-tokens differs from the tokens the features shard tests' >&2
    diff <(printf '%s\n' "$listed") <(printf '%s' "$tested" | sort) >&2 || true
    exit 1
  }
}
defer_check check_feature_graph_tokens

run_admin_rust_case() {
  local name="$1" tokens="$2" graph="$3" expected_status="$4" fail="${5:-}"
  local log="$primitive_probe/admin-rust-$name.log" output="$primitive_probe/admin-rust-$name.out"
  local status=0
  : > "$log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_LOG="$log" \
    PRIMITIVE_CARGO_STUB="$primitive_cargo_stub" PRIMITIVE_CARGO_FAIL="$fail" \
    PRIMITIVE_PACKAGE_LOG="$primitive_probe/admin-rust-$name.packages" \
    PRIMITIVE_RUST_BODY="$primitive_rust_body" PRIMITIVE_CLI_GRAPH="$graph" \
    SELECTION="|valid:v3|$tokens|complete|" \
    bash "$primitive_probe/dispatch.sh" > "$output" 2>&1 || status=$?
  [[ "$status" == "$expected_status" ]] || {
    echo "$name: wrong CLI dependency boundary status ($status)" >&2
    cat "$output" >&2
    exit 1
  }
  [[ "$(grep -cxF 'tree --locked -p codewire-cli-bin --prefix none' "$log" || true)" == 1 ]] || {
    echo "$name: missing or duplicate CLI dependency graph" >&2
    exit 1
  }
  if [[ "$status" == 0 ]]; then
    grep -qF 'customer CLI dependency boundary passed' "$output"
  else
    if grep -qF 'customer CLI dependency boundary passed' "$output"; then
      echo "$name: CLI dependency boundary printed success after failure" >&2
      exit 1
    fi
    [[ "$(wc -l < "$log")" == 1 ]] || {
      echo "$name: Rust verification continued after failed CLI dependency graph" >&2
      exit 1
    }
    case "$graph:$fail" in
      *:tree) grep -qF 'CLI dependency graph failed (status=86)' "$output" ;;
      forbidden:) grep -qF 'customer CLI transitively depends on administrator-only contracts' "$output" ;;
      missing_root:) grep -qF 'dependency graph omits the customer CLI root' "$output" ;;
    esac
  fi
}
defer_check run_admin_rust_case cli rust_pkg_codewire_cli allowed 0
defer_check run_admin_rust_case cli_bin rust_pkg_codewire_cli_bin allowed 0
defer_check run_admin_rust_case admin_proto rust_pkg_codewire_admin_proto allowed 0
defer_check run_admin_rust_case customer_proto rust_pkg_codewire_proto allowed 0
defer_check run_admin_rust_case combined \
  'rust_workspace|rust_pkg_codewire_cli|rust_pkg_codewire_cli_bin|rust_pkg_codewire_admin_proto|rust_pkg_codewire_proto' \
  allowed 0
defer_check run_admin_rust_case forbidden rust_workspace forbidden 1
defer_check run_admin_rust_case missing_root rust_workspace missing_root 1
defer_check run_admin_rust_case cargo_failure rust_workspace allowed 86 tree

# The broker's optional platform adapter must have a production-only graph and
# warning-denied tests even when the default local feature is not enabled.
run_platform_broker_rust_case() {
  local name="$1" token="$2" expected="$3" fail="${4:-}" features="${5-platform}"
  local log="$primitive_probe/broker-$name.log" status=0 graph_count clippy_count test_count
  : > "$log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_LOG="$log" \
    PRIMITIVE_CARGO_STUB="$primitive_cargo_stub" \
    PRIMITIVE_PACKAGE_LOG="$primitive_probe/broker-$name.packages" \
    PRIMITIVE_RUST_BODY="$primitive_rust_body" PRIMITIVE_CARGO_FAIL="$fail" \
    PRIMITIVE_GRAPH_FEATURES="$features" SELECTION="|valid:v3|$token|complete|" \
    bash "$primitive_probe/dispatch.sh" > "$primitive_probe/broker-$name.out" 2>&1 || status=$?
  if [[ -n "$fail" ]]; then
    [[ "$status" == 86 ]] || { echo "$name: lost broker Cargo failure ($status)" >&2; exit 1; }
  elif [[ "$features" != platform ]]; then
    [[ "$status" == 1 ]] || { echo "$name: accepted invalid broker production graph" >&2; exit 1; }
  else
    [[ "$status" == 0 ]] || { cat "$primitive_probe/broker-$name.out" >&2; exit 1; }
  fi
  graph_count="$(grep -c '^tree --locked -p codewire-credential-broker --no-default-features --features platform --edges normal,build ' "$log" || true)"
  clippy_count="$(grep -cxF 'clippy --locked -p codewire-credential-broker --no-default-features --features platform --all-targets -- -D warnings' "$log" || true)"
  test_count="$(grep -cxF 'test --locked -p codewire-credential-broker --no-default-features --features platform --all-targets' "$log" || true)"
  [[ "$graph_count" == "$expected" ]] || { echo "$name: missing or duplicate broker graph check" >&2; exit 1; }
  if [[ "$fail" == tree || "$features" != platform ]]; then
    [[ "$clippy_count" == 0 && "$test_count" == 0 ]] || { echo "$name: broker checks followed invalid graph" >&2; exit 1; }
  elif [[ "$fail" == clippy ]]; then
    [[ "$clippy_count" == "$expected" && "$test_count" == 0 ]] || { echo "$name: tests followed failed broker Clippy" >&2; exit 1; }
  else
    [[ "$clippy_count" == "$expected" && "$test_count" == "$expected" ]] || { echo "$name: missing or duplicate optional broker checks" >&2; exit 1; }
  fi
}
defer_check run_platform_broker_rust_case broker rust_pkg_codewire_credential_broker 1
defer_check run_platform_broker_rust_case workspace rust_workspace 1
defer_check run_platform_broker_rust_case local_dependency rust_pkg_codewire_local_credentials 0
defer_check run_platform_broker_rust_case unrelated rust_pkg_codewire_client 0
defer_check run_platform_broker_rust_case graph_failure rust_pkg_codewire_credential_broker 1 tree
defer_check run_platform_broker_rust_case missing_platform rust_pkg_codewire_credential_broker 1 '' ''
defer_check run_platform_broker_rust_case forbidden_provider rust_pkg_codewire_credential_broker 1 '' platform,platform-test-support
defer_check run_platform_broker_rust_case clippy_failure rust_pkg_codewire_credential_broker 1 clippy
defer_check run_platform_broker_rust_case test_failure rust_pkg_codewire_credential_broker 1 test

# Projected-Pod identity is opt-in and must be qualified when either its shared
# implementation or the orchestration consumer is selected, without relying on
# unrelated workspace feature unification.
run_pod_identity_rust_case() {
  local name="$1" token="$2" expected="$3" fail="${4:-}"
  local log="$primitive_probe/pod-identity-$name.log" status=0 clippy_count test_count
  : > "$log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_LOG="$log" \
    PRIMITIVE_CARGO_STUB="$primitive_cargo_stub" PRIMITIVE_CARGO_FAIL="$fail" \
    PRIMITIVE_PACKAGE_LOG="$primitive_probe/pod-identity-$name.packages" \
    PRIMITIVE_RUST_BODY="$primitive_rust_body" SELECTION="|valid:v3|$token|complete|" \
    bash "$primitive_probe/dispatch.sh" > "$primitive_probe/pod-identity-$name.out" 2>&1 || status=$?
  if [[ -n "$fail" ]]; then
    [[ "$status" == 86 ]] || { echo "$name: lost Pod identity Cargo failure ($status)" >&2; exit 1; }
  else
    [[ "$status" == 0 ]] || { cat "$primitive_probe/pod-identity-$name.out" >&2; exit 1; }
  fi
  clippy_count="$(grep -cxF 'clippy --locked -p codewire-server-core --features kubernetes-identity --all-targets -- -D warnings' "$log" || true)"
  test_count="$(grep -cxF 'test --locked -p codewire-server-core --features kubernetes-identity --lib -- pod_identity::' "$log" || true)"
  [[ "$clippy_count" == "$expected" ]] || { echo "$name: missing or duplicate Pod identity Clippy" >&2; exit 1; }
  if [[ "$fail" == clippy ]]; then
    [[ "$test_count" == 0 ]] || { echo "$name: tests followed failed Pod identity Clippy" >&2; exit 1; }
  else
    [[ "$test_count" == "$expected" ]] || { echo "$name: missing or duplicate Pod identity tests" >&2; exit 1; }
  fi
}
defer_check run_pod_identity_rust_case shared rust_pkg_codewire_server_core 1
defer_check run_pod_identity_rust_case consumer rust_pkg_codewire_orchestration 1
defer_check run_pod_identity_rust_case workspace rust_workspace 1
defer_check run_pod_identity_rust_case unrelated rust_pkg_codewire_client 0
defer_check run_pod_identity_rust_case clippy_failure rust_pkg_codewire_server_core 1 clippy
defer_check run_pod_identity_rust_case test_failure rust_pkg_codewire_server_core 1 test

# A dedicated service may not accidentally inherit the broker's local default
# or enable test-only protected material providers through a transitive edge.
run_credential_service_graph_case() {
  local name="$1" token="$2" expected="$3" fail="${4:-}" features="${5:-platform}"
  local log="$primitive_probe/service-$name.log" status=0
  : > "$log"
  PATH="$primitive_probe/bin:$PATH" PRIMITIVE_CARGO_LOG="$log" \
    PRIMITIVE_CARGO_STUB="$primitive_cargo_stub" \
    PRIMITIVE_PACKAGE_LOG="$primitive_probe/service-$name.packages" \
    PRIMITIVE_RUST_BODY="$primitive_rust_body" PRIMITIVE_CARGO_FAIL="$fail" \
    PRIMITIVE_SERVICE_FEATURES="$features" SELECTION="|valid:v3|$token|complete|" \
    bash "$primitive_probe/dispatch.sh" > "$primitive_probe/service-$name.out" 2>&1 || status=$?
  if [[ -n "$fail" ]]; then
    [[ "$status" == 86 ]] || { echo "$name: lost service graph failure" >&2; exit 1; }
  elif [[ "$features" != platform ]]; then
    [[ "$status" == 1 ]] || { echo "$name: accepted unsafe service graph" >&2; exit 1; }
  else
    [[ "$status" == 0 ]] || { cat "$primitive_probe/service-$name.out" >&2; exit 1; }
  fi
  [[ "$(grep -c '^tree --locked -p codewire-credential-service --edges normal,build ' "$log" || true)" == "$expected" ]] || {
    echo "$name: missing or duplicate service graph proof" >&2; exit 1;
  }
}
defer_check run_credential_service_graph_case service rust_pkg_codewire_credential_service 1
defer_check run_credential_service_graph_case workspace rust_workspace 1
defer_check run_credential_service_graph_case unrelated rust_pkg_codewire_client 0
defer_check run_credential_service_graph_case cargo_failure rust_pkg_codewire_credential_service 1 tree
defer_check run_credential_service_graph_case local_default rust_pkg_codewire_credential_service 1 '' default,local,platform
defer_check run_credential_service_graph_case synthetic_provider rust_pkg_codewire_credential_service 1 '' platform,platform-test-support

awk '
  /^rust_package_args\(\) \{/ { capture = 1 }
  /^run_rust_packages\(\) \{/ { exit }
  capture { print }
' "$ROOT/scripts/ci/verify/run-product-verification.sh" > "$desktop_package_args"
desktop_packages="$(
  cd "$ROOT"
  bash -c '
    set -euo pipefail
    selected() {
      [ "$1" = rust_pkg_codewire_client ] || [ "$1" = rust_pkg_codewire_desktop ]
    }
    RUST_PACKAGE_ARGS=()
    source "$1"
    rust_package_args rust_pkg_
    printf "%s\\n" "${RUST_PACKAGE_ARGS[@]}"
  ' bash "$desktop_package_args"
)"
if ! grep -qx -- '-p' <<<"$desktop_packages" \
    || ! grep -qx -- 'codewire-client' <<<"$desktop_packages" \
    || grep -qx -- 'codewire-desktop' <<<"$desktop_packages"; then
  echo 'detached desktop package leaked into root Cargo workspace arguments' >&2
  exit 1
fi
if [ "$(grep -c '^run_selected_family edge_kind edge ' \
    "$ROOT/scripts/dev/preflight.sh")" -ne 1 ]; then
  echo 'local preflight must invoke edge static verification exactly once' >&2
  exit 1
fi
if grep -qF "find scripts/runtime -type f -name '*.sh'" \
    "$ROOT/scripts/dev/preflight.sh"; then
  echo 'local preflight duplicates the shared runtime syntax owner' >&2
  exit 1
fi
shared_shell_policy="$TMP/shared-shell-policy.sh"
awk '
  /^run_shell_policy\(\) \{/ { capture = 1 }
  capture { print }
  capture && /^}$/ { exit }
' "$ROOT/scripts/ci/verify/run-product-verification.sh" > "$shared_shell_policy"
if grep -Eq 'run_verification_shell_syntax|bash -n|find scripts/runtime|run_policy_core' \
    "$shared_shell_policy"; then
  echo 'selected ShellCheck duplicates shared core or syntax verification' >&2
  exit 1
fi
grep -qxF '  scripts/ci/verify/check-shell-scripts.sh --self-test' "$shared_shell_policy"
# shellcheck disable=SC2016 # Match the runner's literal shell variable.
grep -qxF '    scripts/ci/verify/check-shell-scripts.sh --changed-since "$CODEWIRE_SHELL_POLICY_BASE"' \
  "$shared_shell_policy"
grep -qxF '    scripts/ci/verify/check-shell-scripts.sh' "$shared_shell_policy"
# ShellCheck's base (#3119 A7, M1; infra#1534): a pull request's base, a
# merge-queue batch's main base, or on a push to main the newest main commit
# main CI verified, the selection's own base. An unverified main base is empty,
# so every script is checked; no other event names a base.
# shellcheck disable=SC2016 # Match the workflow's literal expressions.
grep -qxF "          CODEWIRE_SHELL_POLICY_BASE: \${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || (github.event_name == 'push' && github.ref == 'refs/heads/main' && needs.verification-selection.outputs.push_verified_base) || (github.event_name == 'push' && startsWith(github.ref, 'refs/heads/mq/') && needs.verification-selection.outputs.push_base) || '' }}" \
  "$ROOT/.gitea/workflows/ci.yaml" || {
  echo 'Shell policy does not take the pull request base, merge-queue batch base, or verified main base' >&2
  exit 1
}
grep -qF 'run_selected_family dev_smoke_script_tests dev-smoke-script-tests' \
  "$ROOT/scripts/dev/preflight.sh"
[ "$(VERIFICATION_SELECTION='|valid:v3|dev_smoke_script_tests|complete|' \
  "$ROOT/scripts/ci/verify/run-product-verification.sh" tooling-parts)" = dev-smoke-script-tests ]
if grep -qF 'select-migration-gates' "$WORKFLOW"; then
  echo 'workflow still calls the retired selector' >&2
  exit 1
fi

bash -n \
  "$SELECTOR" \
  "$ROOT/scripts/ci/select/emit-verification-matrices.sh" \
  "$ROOT/scripts/ci/select/require-verification-results.sh" \
  "$ROOT/scripts/ci/receipts/verify-tested-tree-receipt.sh" \
  "$ROOT/scripts/ci/receipts/verify-release-tag-receipt.sh" \
  "$ROOT/scripts/ci/tests/test-require-verification-results.sh" \
  "$ROOT/scripts/ci/tests/test-emit-verification-matrices.sh" \
  "$ROOT/scripts/ci/tests/test-verify-tested-tree-receipt.sh" \
  "$ROOT/scripts/ci/tests/test-verify-release-tag-receipt.sh" \
  "$ROOT/scripts/ci/verify/run-product-verification.sh" \
  "$ROOT/scripts/ci/verify/integration-postgres.sh" \
  "$ROOT/scripts/ci/verify/run-integration-verification.sh" \
  "$ROOT/scripts/ci/tests/test-integration-postgres.sh" \
  "$ROOT/scripts/ci/tests/test-rust-owned-fixtures.sh" \
  "$ROOT/scripts/ci/verify/rust-stack-rehearsal.sh" \
  "$ROOT/scripts/dev/preflight.sh" \
  "$ROOT/.githooks/pre-push"

defer_slow_check "$ROOT/scripts/ci/tests/test-pre-push-worktree.sh"
defer_slow_check "$ROOT/scripts/ci/tests/test-push-check-shellcheck.sh"
defer_check "$ROOT/scripts/ci/tests/test-push-check-desktop-lock.sh"
defer_check "$ROOT/scripts/ci/tests/test-push-check-sdk-ts.sh"
defer_check "$ROOT/scripts/ci/tests/test-push-check-database-lanes.sh"
defer_check "$ROOT/scripts/ci/tests/test-push-check-policy-guards.sh"
defer_slow_check "$ROOT/scripts/ci/tests/test-emit-verification-matrices.sh"

# Main CI runs start at once, one group per commit. A main push whose
# selection starts after main moved on says which commit superseded it, and
# dispatches nothing; main's tip runs everything selected.
# Execute the checked-in step against a stub remote.
# test-ci-workflow-structure.py proves the dispatch reads this step's
# decision and every Kind producer skips a superseded commit.
superseded_step="$TMP/ci-superseded-step.sh"
awk '
  /- name: Skip a superseded main commit/ { scope = 1 }
  scope && /^        run: \|$/ { run = 1; next }
  run && /^          / { print substr($0, 11); next }
  run { exit }
' "$WORKFLOW" >"$superseded_step"
[[ -s "$superseded_step" ]] || { echo 'superseded main step was not extracted' >&2; exit 1; }
mkdir -p "$TMP/superseded-bin"
cat >"$TMP/superseded-bin/git" <<'GIT'
#!/usr/bin/env bash
printf 'git %s\n' "$*" >>"$FAKE_GIT_CALLS"
[[ "$*" == 'ls-remote origin refs/heads/main' ]] || exit 64
[[ -n "${FAKE_MAIN_SHA:-}" ]] || exit 1
printf '%s\trefs/heads/main\n' "$FAKE_MAIN_SHA"
GIT
chmod +x "$TMP/superseded-bin/git"
# superseded_case EVENT REF MAIN -> outputs, then "summary:" lines, or "failed"
superseded_case() {
  local event="$1" ref="$2" main="$3"
  : >"$TMP/superseded-output"; : >"$TMP/superseded-summary"; : >"$TMP/git-calls"
  if env PATH="$TMP/superseded-bin:$PATH" FAKE_MAIN_SHA="$main" FAKE_GIT_CALLS="$TMP/git-calls" \
      EVENT_NAME="$event" EVENT_REF="$ref" GITHUB_SHA=1111111111111111111111111111111111111111 \
      GITHUB_OUTPUT="$TMP/superseded-output" GITHUB_STEP_SUMMARY="$TMP/superseded-summary" \
      bash "$superseded_step" >/dev/null 2>&1; then
    cat "$TMP/superseded-output"
    sed 's/^/summary: /' "$TMP/superseded-summary"
  else
    echo failed
  fi
}
tip=1111111111111111111111111111111111111111
newer=2222222222222222222222222222222222222222
[[ "$(superseded_case push refs/heads/main "$tip")" == superseded=false ]] || {
  echo "main's tip run was treated as superseded" >&2; exit 1; }
[[ "$(superseded_case push refs/heads/main "$newer")" == "superseded=true
superseded_by=$newer
summary: superseded by $newer: main's queued run verifies this commit's changes" ]] || {
  echo 'a main run behind main'"'"'s tip did not record its supersession' >&2; exit 1; }
for not_main in 'pull_request refs/pull/7/head' 'workflow_dispatch refs/heads/main' 'push refs/heads/feature'; do
  read -r event ref <<<"$not_main"
  [[ "$(superseded_case "$event" "$ref" "$newer")" == superseded=false && ! -s "$TMP/git-calls" ]] || {
    echo "a $event run on $ref was judged against main" >&2; exit 1; }
done
[[ "$(superseded_case push refs/heads/main '')" == failed ]] || {
  echo 'an unreadable canonical main did not fail closed' >&2; exit 1; }
[[ "$(superseded_case push refs/heads/main not-a-commit)" == failed ]] || {
  echo 'a malformed canonical main did not fail closed' >&2; exit 1; }

# Pull-request scope (#3119 step 2.1, owner decision 2026-10-21): a pull
# request runs every family its paths select, as a push to main does, except
# Kind, which only the ci-full label adds.
scope_event() {
  # NAME TITLE LABEL... -> a pull_request event payload as Forgejo sends it
  local name="$1" title="$2" labels='' label
  shift 2
  for label in "$@"; do
    labels="${labels:+$labels,}{\"id\":7,\"name\":\"${label}\",\"color\":\"0366d6\"}"
  done
  printf '{"action":"labeled","number":7,"pull_request":{"number":7,"title":"%s","body":"","labels":[%s],"base":{"label":"main","ref":"main"},"head":{"label":"feature","ref":"feature"}},"repository":{"name":"codewire","full_name":"codewire/codewire"},"sender":{"login":"noel","full_name":"Noel"}}\n' \
    "$title" "$labels" > "$TMP/${name}.event.json"
  printf '%s\n' "$TMP/${name}.event.json"
}

scope_select() {
  # EVENT EVENT_PATH PATHS_FILE (EVENT_PATH may be empty)
  local event="$1" event_path="$2" paths="$3" ref=refs/pull/7/head
  local -a inputs=()
  if [ "$event" = push ]; then ref=refs/heads/main; fi
  if [ -n "$event_path" ]; then inputs+=("GITHUB_EVENT_PATH=$event_path"); fi
  env -u GITHUB_OUTPUT -u GITHUB_EVENT_PATH -u KIND_E2E_OPT_IN \
    "${inputs[@]}" GITHUB_EVENT_NAME="$event" GITHUB_REF="$ref" \
    "${SCOPE_SELECTOR:-$SELECTOR}" "$paths" </dev/null
}

no_labels="$(scope_event no_labels 'feat: change')"
ci_full="$(scope_event ci_full 'feat: change' ci-full)"
kind_label="$(scope_event kind_label 'feat: change' kind-e2e)"
kind_marker="$(scope_event kind_marker 'feat: change [kind-e2e]')"
lookalike="$(scope_event lookalike 'feat: ci-full is not a label' ci ci/r2-cache-canary ci-fuller)"

# NAME|PATHS (space separated). Each case's checks read only its paths file.
scope_case() {
  local name="$1" paths="$TMP/scope-$1.paths" push_output pr_output main_output main_tokens
  local push_tokens kind_event
  # A push to main as it selects with Kind (the switch true); ci-full
  # compares against it.
  push_output="$(SCOPE_SELECTOR="$SELECTOR_KIND_ON" scope_select push '' "$paths")"
  pr_output="$(scope_select pull_request "$no_labels" "$paths")"

  # The checked-in switch keeps that selection on a push to main, less kind
  # while it defers Kind, and nothing else.
  main_output="$(scope_select push '' "$paths")"
  main_tokens="$(selection_tokens "$(selection_value "$push_output")")"
  if [ -z "$MAIN_PUSH_KIND" ]; then
    main_tokens="$(grep -vx kind <<<"$main_tokens" || true)"
  fi
  [ "$(selection_tokens "$(selection_value "$main_output")")" = "$main_tokens" ] || {
    echo "${name}: the switch changed a push to main beyond Kind" >&2
    exit 1
  }
  # A pull request without a label selects what main does, without Kind.
  push_tokens="$(selection_tokens "$(selection_value "$push_output")" | grep -Evx 'edge_kind|kind|kind_tools|kind_tools_omittable' || true)"
  [ "$(selection_tokens "$(selection_value "$pr_output")")" = "$push_tokens" ] || {
    echo "${name}: a pull request no longer selects main's families" >&2
    exit 1
  }
  if grep -Fq '|pr_quick|' <<<"$pr_output"; then
    echo "${name}: a pull request still carries the retired quick marker" >&2
    exit 1
  fi
  # Labels that only resemble ci-full, and ci-full in the title, add nothing.
  [ "$(scope_select pull_request "$lookalike" "$paths")" = "$pr_output" ] || {
    echo "${name}: a lookalike label or title changed a pull request's selection" >&2
    exit 1
  }
  # ci-full gets exactly what a push to main selects with Kind, even while
  # the switch defers Kind on the push.
  [ "$(scope_select pull_request "$ci_full" "$paths")" = "$push_output" ] || {
    echo "${name}: ci-full does not select what a push to main does" >&2
    scope_select pull_request "$ci_full" "$paths" >&2
    exit 1
  }
  # Kind runs only on the schedule and ci-full (owner, 2026-10-21): the
  # retired kind-e2e label and title marker add nothing.
  for kind_event in "$kind_label" "$kind_marker"; do
    [ "$(scope_select pull_request "$kind_event" "$paths")" = "$pr_output" ] || {
      echo "${name}: the retired kind-e2e opt-in still selects Kind" >&2
      exit 1
    }
  done
}
while IFS='|' read -r name paths_list; do
  tr ' ' '\n' <<<"$paths_list" > "$TMP/scope-${name}.paths"
  defer_check scope_case "$name"
done <<'CASES'
docs|docs/dev/AGENT-WORKFLOW.md
rust_cli|crates/codewire-cli/src/main.rs
broker_database|crates/codewire-credential-broker/src/provider_enrollment.rs
transport|crates/codewire-daemon/src/lib.rs
dashboard_kind|crates/codewire-dashboard-web/src/lib.rs
browser_spec|apps/dashboard/e2e/sandbox-lifecycle.spec.ts
release_shell|scripts/ci/release/package-cw-release.sh
selector_policy|scripts/ci/select/select-verification.sh .gitea/workflows/ci.yaml
mixed|docs/dev/CI-ARCHITECTURE.md crates/codewire-cli/src/main.rs scripts/ci/release/package-cw-release.sh
CASES

# The Kind cases above must really exercise Kind, and the Rust cases their
# crate tests on a pull request.
for kind_case in dashboard_kind browser_spec; do
  kind_case_output="$(SCOPE_SELECTOR="$SELECTOR_KIND_ON" scope_select push '' "$TMP/scope-${kind_case}.paths")"
  grep -Fq '|kind|' <<<"$kind_case_output" || {
    echo "${kind_case}: fixture no longer selects Kind on main" >&2
    exit 1
  }
done
for rust_case in rust_cli broker_database transport mixed; do
  grep -Eq '\|(rust|transport)\|' <<<"$(selection_value \
      "$(scope_select pull_request "$no_labels" "$TMP/scope-${rust_case}.paths")")" || {
    echo "${rust_case}: a pull request does not run its Rust tests" >&2
    exit 1
  }
done

# An unchanged pull request runs policy alone.
: > "$TMP/scope-empty.paths"
assert_tokens scope_unchanged 'policy' \
  "$(scope_select pull_request "$no_labels" "$TMP/scope-empty.paths")"

# An unclassified path fails closed: a pull request selects all product
# verification, Kind still only with ci-full.
printf 'unclassified-scope-fixture.bin\n' > "$TMP/scope-unclassified.paths"
unclassified_pr="$(scope_select pull_request "$no_labels" "$TMP/scope-unclassified.paths" 2>/dev/null)"
assert_contract_field scope_unclassified "$unclassified_pr" classification unclassified
assert_contract_field scope_unclassified "$unclassified_pr" required_local_mode full
if grep -Fq '|kind|' <<<"$unclassified_pr"; then
  echo 'an unclassified pull request ran Kind without ci-full' >&2
  exit 1
fi
[ "$(scope_select pull_request "$ci_full" "$TMP/scope-unclassified.paths" 2>/dev/null)" \
  = "$(SCOPE_SELECTOR="$SELECTOR_KIND_ON" scope_select push '' "$TMP/scope-unclassified.paths" 2>/dev/null)" ] || {
  echo 'ci-full on an unclassified pull request differs from main' >&2
  exit 1
}

# Required verification passes a pull request with exactly its dispatched
# groups, even when every artifact fact says affected, and fails it when one
# of them does not run.
pr_dispatch_and_require() {
  local selection="$1" missing="${2:-}" output="$TMP/scope-dispatch.out" group value job
  local -a results=()
  : > "$output"
  VERIFICATION_SELECTION="$selection" VERIFICATION_TESTED_TREE_RECEIPT=fallback \
    CW_PACKAGE_SELECTED=true DESKTOP_PACKAGE_SELECTED=true WORKSPACE_IMAGE_SELECTED=true \
    GITHUB_OUTPUT="$output" "$ROOT/scripts/ci/select/emit-verification-matrices.sh"
  local -a jobs
  while IFS='=' read -r group value; do
    group="${group%_expected}"
    results+=("VERIFICATION_${group^^}_EXPECTED=$value")
    jobs=("${group^^}")
    if [ "$group" = rust_shards ]; then
      jobs=(RUST_PACKAGES)
    fi
    # Rust checks runs with the test archives' build (compile once).
    if [ "$group" = rust_compile ]; then
      jobs=(RUST_COMPILE RUST_CHECKS)
    fi
    for job in "${jobs[@]}"; do
      if [ "$value" = true ] && [ "$job" != "$missing" ]; then
        results+=("VERIFICATION_${job}_RESULT=success")
      else
        results+=("VERIFICATION_${job}_RESULT=skipped")
      fi
    done
  done < "$output"
  env VERIFICATION_SELECTION="$selection" VERIFICATION_SELECTION_RESULT=success \
    VERIFICATION_TESTED_TREE_RECEIPT=fallback "${results[@]}" \
    "$ROOT/scripts/ci/select/require-verification-results.sh" >/dev/null 2>&1
}
for scope_case in rust_cli dashboard_kind release_shell selector_policy mixed; do
  pr_selection="$(selection_value "$(scope_select pull_request "$no_labels" "$TMP/scope-${scope_case}.paths")")"
  pr_dispatch_and_require "$pr_selection" || {
    echo "${scope_case}: Required verification rejected a green pull request" >&2
    exit 1
  }
  if grep -Fq '|rust|' <<<"$pr_selection" \
      && pr_dispatch_and_require "$pr_selection" RUST_PACKAGES; then
    echo "${scope_case}: Required verification accepted a pull request without its crate tests" >&2
    exit 1
  fi
done
# Policy always runs on main, so the release-tag receipt finds a green
# capability group in every main run.
for scope_case in docs rust_cli broker_database transport release_shell selector_policy; do
  main_selection="$(selection_value "$(scope_select push '' "$TMP/scope-${scope_case}.paths")")"
  grep -Fq '|policy|' <<<"$main_selection" || {
    echo "${scope_case}: a main push selects no policy group" >&2
    exit 1
  }
done
# A pull request's run carries the receipt main may reuse.
receipt_env=(GITHUB_EVENT_NAME=pull_request GITHUB_REPOSITORY=codewire/codewire
  GITHUB_RUN_ID=501 GITHUB_SHA=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb CODEWIRE_PR_NUMBER=7
  CODEWIRE_BASE_COMMIT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  CODEWIRE_HEAD_COMMIT=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  CODEWIRE_HEAD_TREE=cccccccccccccccccccccccccccccccccccccccc)
receipt_for() {
  env -i PATH="$PATH" "${receipt_env[@]}" VERIFICATION_SELECTION="$1" \
    python3 -I -B "$ROOT/scripts/ci/receipts/emit-verification-receipt.py"
}
receipt_for "$(selection_value "$(scope_select pull_request "$no_labels" "$TMP/scope-rust_cli.paths")")" \
  | grep -Fq 'CODEWIRE_CI_VERIFICATION_RECEIPT=' || {
  echo 'a pull-request run did not emit its receipt' >&2
  exit 1
}

# Branch protection requires two status contexts on main (#3119 step 2.2;
# infra's forgejo-codewire-branch-protection.json pins the same names).
# Forgejo names a status "<workflow> / <job> (<event>)", so renaming either
# workflow or job, or dropping its trigger, would block every merge.
python3 - "$WORKFLOW" "$ROOT/.gitea/workflows/source-approval.yml" <<'PY'
import sys
import yaml

REQUIRED = {
    "CI / Required verification (pull_request)",
    "Supply-chain scan / Supply-chain scan (pull_request_target)",
}
contexts = set()
for path in sys.argv[1:]:
    workflow = yaml.safe_load(open(path, encoding="utf-8"))
    triggers = workflow.get("on", workflow.get(True))
    for job in workflow["jobs"].values():
        for event in triggers:
            contexts.add(f"{workflow['name']} / {job.get('name', '')} ({event})")
missing = REQUIRED - contexts
if missing:
    raise SystemExit(f"required status contexts no workflow produces: {sorted(missing)}")
PY

# A label change starts no run (infra#2599), and the workflow no longer reduces a
# pull request.
python3 - "$WORKFLOW" <<'PY'
import sys
import yaml

workflow = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
triggers = workflow.get("on", workflow.get(True))
types = set(triggers["pull_request"].get("types", []))
wanted = {"opened", "synchronize", "reopened"}
if types != wanted:
    raise SystemExit(f"pull_request types {sorted(types)} != {sorted(wanted)}")
steps = workflow["jobs"]["verification-selection"]["steps"]
select = [step for step in steps if step.get("id") == "select"]
if len(select) != 1 or "VERIFICATION_PR_SCOPE" in select[0].get("env", {}):
    raise SystemExit("the selection step still sets the retired pull-request scope")
PY
if rg -n 'VERIFICATION_PR_SCOPE|pr_quick' "$ROOT/scripts/ci/select" "$ROOT/scripts/dev/preflight.sh" \
    "$ROOT/scripts/ci/receipts" "$WORKFLOW"; then
  echo 'the retired quick pull-request scope remains' >&2
  exit 1
fi

# A dispatched heavy job always has work, and selected work is always
# dispatched: the emitter's decisions are evaluated against the workflow's own
# step conditions, for realistic selections and for every token alone, with
# policy, Kind or Edge, under every artifact fact.
job_work_selections="$TMP/job-work-selections.txt"
: > "$job_work_selections"
for scope_case in docs rust_cli broker_database transport dashboard_kind browser_spec \
    release_shell selector_policy mixed; do
  for scope_event_name in push pull_request; do
    if [ "$scope_event_name" = push ]; then
      scope_output="$(scope_select push '' "$TMP/scope-${scope_case}.paths")"
      selection_value "$(SCOPE_SELECTOR="$SELECTOR_KIND_ON" \
        scope_select push '' "$TMP/scope-${scope_case}.paths")" >> "$job_work_selections"
    else
      scope_output="$(scope_select pull_request "$no_labels" "$TMP/scope-${scope_case}.paths")"
    fi
    selection_value "$scope_output" >> "$job_work_selections"
  done
done
selection_value "$(env -u GITHUB_OUTPUT GITHUB_EVENT_NAME=workflow_dispatch \
  VERIFICATION_REQUEST=all "$SELECTOR")" >> "$job_work_selections"
# Scheduled runs: Kind alone, or nothing.
selection_value "$(schedule_paths "$SELECTOR_KIND_OFF" apps/dashboard/e2e/ssr-dashboard.environments.ssr.ts)" \
  >> "$job_work_selections"
selection_value "$(schedule_paths "$SELECTOR_KIND_OFF" docs/dev/AGENT-WORKFLOW.md)" >> "$job_work_selections"
check_job_work() {
python3 -B - "$WORKFLOW" "$ROOT/scripts/ci/select/emit-verification-matrices.sh" \
    "$job_work_selections" "$DEFERRED_JOBS" <<'PY'
import atexit
import concurrent.futures
import itertools
import os
import re
import subprocess
import sys
import tempfile

import yaml

workflow_path, emitter, realistic_path = sys.argv[1:4]
workers = int(sys.argv[4])
workflow = yaml.safe_load(open(workflow_path, encoding="utf-8"))
jobs = workflow["jobs"]

# The steps that verify something. Every other step of a checked job must be
# a named support step (setup, guard or cleanup), so a new step is classified
# before this fixture accepts it.
WORK = {
    "policy": {"Run Policy"},
    "contracts": {"Run Contracts"},
    "standard": {"Run the selected Standard families side by side"},
    "design-fixtures": {"Run Design fixtures shard"},
    # One step runs the selected Tooling families; the product runner's
    # tooling-parts owns their selection conditions (checked per selection
    # below, as these steps' own conditions were).
    "tooling": {"Run the selected Tooling families side by side"},
    "rust-compile": {"Run the build legs"},
    "rust-checks": {"Run the Rust checks"},
    "rust-stack-frames": {"Check orchestration stack frames"},
    "rust-sdk-package": {"Package the Rust SDK"},
    "rust-packages": {"Run the Rust packages shard"},
    "rust-features": {"Run the Rust features shard"},
    "rust-transport": {
        "Verify curated Rust image workspace locks", "Run selected Rust and transport",
        "Run artifact-selected desktop package",
    },
    "database": {"Run Database"},
    "services-control": {"Run Service integration"},
    "services-runtime": {"Run Service integration"},
    "kind-workspace": {"Build and verify exact source workspace"},
    "kind-product": {"Build exact Kind service images"},
    "kind-daemon": {"Build exact Kind daemon image"},
    "kind-smokes": {"Build all host smoke and contract binaries"},
    "edge-kind": {"Run the shard Kind gate"},
}
SUPPORT = {
    "Reuse exact PR-head content verification",
    # A guard: on a pull request a costly job ends at its start once a check
    # of its run has failed (fail-fast-watch.py --at-start, infra#1632).
    "Stop if a check of this run has already failed",
    "Service control-plane integration not selected", "Service runtime-plane integration not selected",
    "Resolve service control-plane scope",
    "Resolve service runtime-plane scope",
    "Verify sealed Rust toolchain", "Verify sealed policy tools", "Verify sealed delivery-contract tools",
    "Verify sealed producer tools", "Verify sealed producer tools and isolated Buildx load",
    "Verify Rust cache capacity", "Verify Rust protobuf compiler", "Verify GPUI and Wry build prerequisites",
    "Verify Kind runner tools", "Select best-effort shared Rust cache", "Select existing compiler cache",
    "Select the warm Rust cache", "Report the warm Rust cache", "Bound cargo jobs by memory",
    "Declare a metal Kata guest",
    "Fetch merge base history without branch or tag sweep",
    "Check out merged PR tree",
    "Bring the warm build folder to this commit", "Put the build folder on disk", "Publish the test archives",
    "Fetch and verify the test archive", "Install pinned cargo-nextest",
    "Fetch and verify the feature-graph test archives", "Fetch and verify the local-vmm test archives",
    "Unpack the feature-graph test archives", "Unpack the local-vmm test archives",
    "Put the merged source in place",
    "Fetch and verify the database archives", "Unpack the database archives",
    "Fetch and verify the service control-plane archives", "Unpack the service control-plane archives",
    "Fetch and verify the service runtime-plane archives", "Unpack the service runtime-plane archives",
    "Select independent workspace caches",
    "Install pinned protoc for Rust builds", "Install pinned protoc for Rust-backed standard checks",
    "Install pinned protoc for Rust and guest builds", "Install pinned protoc for Rust compilation",
    "Install locked dashboard browser-test dependencies",
    "Set up Go 1.27.5", "Set up Go 1.27.5 for security checks", "Set up Go 1.27.5 for DERP interop",
    "Set up Node.js 22.23.4",
    "Set up pinned Darwin C cross-check tools",
    "Clean workspace cache credentials",
    "Clean compiler cache credentials", "Report and clean Rust cache", "Make the fixture images present",
    "Start integration Postgres",
    "Wait for integration Postgres", "Stop integration Postgres",
    "Require fresh artifact download directories outside the checkout",
    "Download exact workspace producer output", "Download exact product producer output",
    "Download exact smoke producer output", "Download exact daemon producer output",
    "Write the pinned workspace record",
    "Upload dashboard browser test results on failure", "Upload design-fixture diagnostics on failure",
    "Upload dashboard browser JSON report",
    "Delete the shard Kind cluster", "Export verified workspace", "Upload successful workspace output",
    "Export non-promotable product images", "Upload successful product output",
    "Export non-promotable daemon image", "Upload successful daemon output",
    "Export only completed smoke executables", "Upload successful smoke output",
}

TOKEN_RE = re.compile(r"\s*(&&|\|\||==|!=|!|\(|\)|,|'(?:[^']|'')*'|[A-Za-z_][A-Za-z0-9_.-]*)")


def tokenize(text):
    tokens, position = [], 0
    while position < len(text):
        match = TOKEN_RE.match(text, position)
        if not match:
            if text[position:].strip() == "":
                break
            raise SystemExit(f"unsupported expression syntax at {text[position:]!r}")
        tokens.append(match.group(1))
        position = match.end()
    return tokens


def truthy(value):
    return value not in ("", False, None)


def compile_expression(expression):
    """The expression as a function of the context. Each expression is parsed
    once and evaluated for every combination below."""
    text = expression.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    tokens = tokenize(text)
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take(expected=None):
        nonlocal position
        token = peek()
        if expected is not None and token != expected:
            raise SystemExit(f"expected {expected!r}, found {token!r} in {expression!r}")
        position += 1
        return token

    def primary():
        token = take()
        if token == "(":
            value = disjunction()
            take(")")
            return value
        if token == "!":
            operand = primary()
            return lambda context: not truthy(operand(context))
        if token.startswith("'"):
            literal = token[1:-1].replace("''", "'")
            return lambda context: literal
        if peek() == "(":
            take("(")
            arguments = []
            while peek() != ")":
                arguments.append(disjunction())
                if peek() == ",":
                    take(",")
            take(")")
            if token == "contains":
                return lambda context: str(arguments[1](context)) in str(arguments[0](context))
            if token in ("always", "success"):
                return lambda context: True
            if token in ("failure", "cancelled"):
                return lambda context: False
            raise SystemExit(f"unsupported function {token}")
        return lambda context: context.get(token, "")

    def compare(operator, left, right):
        if operator == "==":
            return lambda context: str(left(context)) == str(right(context))
        return lambda context: str(left(context)) != str(right(context))

    def comparison():
        left = primary()
        while peek() in ("==", "!="):
            operator = take()
            left = compare(operator, left, primary())
        return left

    # Like Actions, && and || yield an operand, so `a && 'x' || 'y'` is a value.
    def both(left, right):
        def value(context):
            first = left(context)
            return right(context) if truthy(first) else first
        return value

    def either(left, right):
        def value(context):
            first = left(context)
            return first if truthy(first) else right(context)
        return value

    def conjunction():
        value = comparison()
        while peek() == "&&":
            take()
            value = both(value, comparison())
        return value

    def disjunction():
        value = conjunction()
        while peek() == "||":
            take()
            value = either(value, conjunction())
        return value

    result = disjunction()
    if position != len(tokens):
        raise SystemExit(f"trailing tokens in {expression!r}")
    return result


compiled_expressions = {}


def expression_value(expression, context):
    if expression not in compiled_expressions:
        compiled_expressions[expression] = compile_expression(expression)
    return compiled_expressions[expression](context)


def evaluate(expression, context):
    return expression_value(expression, context) not in ("", False, None)


def env_value(expression, context):
    """An env entry as the runner passes it: a string."""
    if "${{" not in str(expression):
        return str(expression)
    result = expression_value(expression, context)
    if isinstance(result, bool):
        return "true" if result else "false"
    return str(result)


def run_emitter(selection, cw, desktop):
    with tempfile.NamedTemporaryFile("r") as output:
        environment = dict(
            os.environ, VERIFICATION_SELECTION=selection, VERIFICATION_TESTED_TREE_RECEIPT="fallback",
            CW_PACKAGE_SELECTED=cw, DESKTOP_PACKAGE_SELECTED=desktop,
            VERIFICATION_SUPERSEDED="false", GITHUB_OUTPUT=output.name,
        )
        subprocess.run([emitter], env=environment, check=True, stderr=subprocess.DEVNULL)
        return dict(line.strip().split("=", 1) for line in open(output.name) if line.strip())


# The emitter reads only the selection and the two artifact facts, so each
# combination of them runs it once, and the combinations run side by side.
emitter_outputs = {}


def dispatch_all(keys):
    keys = sorted(set(keys) - set(emitter_outputs))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for key, outputs in zip(keys, pool.map(lambda key: run_emitter(*key), keys)):
            emitter_outputs[key] = outputs


def dispatch(selection, cw, desktop):
    if (selection, cw, desktop) not in emitter_outputs:
        dispatch_all([(selection, cw, desktop)])
    return emitter_outputs[(selection, cw, desktop)]


tooling_cache = {}
tooling_runner = os.path.join(os.path.dirname(os.path.abspath(workflow_path)), "..", "..",
                              "scripts", "ci", "verify", "run-product-verification.sh")


def tooling_parts(selection):
    """The Tooling families the product runner runs for this selection."""
    if selection not in tooling_cache:
        tooling_cache[selection] = subprocess.run(
            [tooling_runner, "tooling-parts"], env=dict(os.environ, VERIFICATION_SELECTION=selection),
            check=True, capture_output=True, text=True).stdout.split()
    return tooling_cache[selection]


scope_cache = {}
# A fetch miss builds in place only on a guest big enough to (infra#2471); the
# scope steps see main's warm VM memory from this fixture, never the host's.
warm_meminfo = tempfile.NamedTemporaryFile("w", suffix=".meminfo", delete=False)
warm_meminfo.write("MemTotal:       70254592 kB\n")
warm_meminfo.close()
atexit.register(os.unlink, warm_meminfo.name)


def run_scope_step(step, context):
    environment = {key: env_value(entry, context) for key, entry in step.get("env", {}).items()}
    key = (step["run"], tuple(sorted(environment.items())))
    if key not in scope_cache:
        with tempfile.NamedTemporaryFile("r") as output:
            subprocess.run(["bash", "-c", step["run"]], check=True,
                           env=dict(PATH=os.environ["PATH"], GITHUB_OUTPUT=output.name,
                                    CODEWIRE_CI_MEMINFO=warm_meminfo.name, **environment))
            scope_cache[key] = dict(line.strip().split("=", 1) for line in open(output.name) if line.strip())
    return scope_cache[key]


def legs(job):
    matrix = job.get("strategy", {}).get("matrix")
    if not matrix:
        return [{}]
    return [{"matrix.shard.slug": shard["slug"]} for shard in matrix["shard"]]


def job_work(job_id, base_context):
    """Per leg, the work steps that would run."""
    job = jobs[job_id]
    # Only scope steps whose outputs a later step condition reads are run.
    read_ids = set(re.findall(r"steps\.([A-Za-z0-9_-]+)\.outputs\.",
                              " ".join(str(step.get("if", "")) for step in job["steps"])))
    result = []
    for leg in legs(job):
        context = dict(base_context, **leg)
        # Step conditions read the job's BUILD_ONCE (compile once, infra#1632).
        if "BUILD_ONCE" in (job.get("env") or {}):
            context["env.BUILD_ONCE"] = env_value(job["env"]["BUILD_ONCE"], context)
        ran = []
        for step in job["steps"]:
            name = step.get("name") or step.get("uses", "")
            if "if" not in step or evaluate(step["if"], context):
                if step.get("id") in read_ids and "run" in step:
                    for key, value in run_scope_step(step, context).items():
                        context[f"steps.{step['id']}.outputs.{key}"] = value
                if name in WORK[job_id]:
                    ran.append(name)
        result.append(ran)
    return result


# Every step of a checked job is classified as work or support.
for job_id, work in WORK.items():
    names = {step.get("name") for step in jobs[job_id]["steps"] if "name" in step}
    if not work <= names:
        raise SystemExit(f"{job_id}: work steps no longer exist: {sorted(work - names)}")
    unclassified = names - work - SUPPORT
    if unclassified:
        raise SystemExit(f"{job_id}: classify these steps as work or support: {sorted(unclassified)}")
# A work step that carries its own selection condition must also never be
# left undispatched: when it would run, its job starts. Unconditional work
# (Kind builders, the compile) runs whenever its job is dispatched.
SELECTION_GATED = {
    job_id: {step["name"] for step in jobs[job_id]["steps"]
             if step.get("name") in work
             and re.search(r"outputs\.selection|_selected|steps\.", str(step.get("if", "")))}
    for job_id, work in WORK.items()
}
capability_jobs = {job_id for job_id, job in jobs.items()
                   if re.search(r"outputs\.[a-z_]+_expected == 'true'", job.get("if", ""))}
if capability_jobs - set(WORK):
    raise SystemExit(f"capability jobs without work classification: {sorted(capability_jobs - set(WORK))}")

# The events that reach these jobs.
EVENTS = {
    "push to main": {"github.event_name": "push", "github.ref": "refs/heads/main"},
    "pull request": {"github.event_name": "pull_request", "github.ref": "refs/pull/7/head"},
    "dispatch": {"github.event_name": "workflow_dispatch", "github.ref": "refs/heads/main"},
    "schedule": {"github.event_name": "schedule", "github.ref": "refs/heads/main"},
}

realistic = [line.strip() for line in open(realistic_path) if line.strip()]
universe = sorted({token for selection in realistic for token in selection.strip("|").split("|")}
                  - {"valid:v3", "complete"} | {"ios", "rust_pkg_codewire_desktop",
                                                "transport_derp_contract", "contracts_proto", "go_tailnet",
                                                "security_go", "go_consumer_interop",
                                                "workspace_agents", "change_class_workspace_pin"})
synthetic = set()
for token in universe:
    for extra in ((), ("policy", "policy_shell_omittable"), ("kind",), ("edge_kind",)):
        synthetic.add("|valid:v3|" + "|".join(sorted({token, *extra})) + "|complete|")
synthetic.add("|valid:v3|complete|")
checked = 0
# Compile once (infra#1632): a service job whose archives are ready compiles
# nothing and runs from them; one whose fetch missed (evicted, or nothing was
# built for the run) builds in place, as before, and never fails for it.
SERVICE_COMPILE_STEPS = {
    "Select best-effort shared Rust cache", "Install pinned protoc for Rust compilation",
    "Report and clean Rust cache",
}
for job_id, plane in (("services-control", "control-plane"), ("services-runtime", "runtime-plane")):
    archive_steps = {f"Unpack the service {plane} archives", "Install pinned cargo-nextest"}
    for ready in ("true", "false", ""):
        context = {
            "needs.verification-selection.outputs.tested_tree_receipt": "fallback",
            "steps.service-scope.outputs.selected": "true",
            "steps.services-archives.outputs.ready": ready,
        }
        ran = {step["name"] for step in jobs[job_id]["steps"]
               if "name" in step and ("if" not in step or evaluate(step["if"], context))}
        took, skipped = ((archive_steps, SERVICE_COMPILE_STEPS) if ready == "true"
                         else (SERVICE_COMPILE_STEPS, archive_steps))
        if not took <= ran or ran & skipped:
            raise SystemExit(f"{job_id} with archives ready={ready!r} ran {sorted(ran)}")
        # The service run takes the archives only when they are ready (its
        # RUST_SERVICE_ARCHIVES expression is pinned in the job block check).
        run_step = next(step for step in jobs[job_id]["steps"] if step.get("name") == "Run Service integration")
        if not run_step["env"]["RUST_SERVICE_ARCHIVES"].startswith(
                "${{ steps.services-archives.outputs.ready == 'true' && "):
            raise SystemExit(f"{job_id}: the service run must take the archives only when ready")
print("service jobs: ready archives run without compiling; a fetch miss builds in place")

dispatch_all((selection, cw, desktop) for selection in set(realistic) | synthetic
             for cw in ("true", "false") for desktop in ("true", "false"))
for selection in sorted(set(realistic) | synthetic):
    # A scheduled selection dispatches no artifact group.
    scheduled_only = "|scheduled|" in selection
    for event, cw, desktop, kind_workspace in itertools.product(
            ("push to main", "pull request"),
            ("true", "false"), ("true", "false"), ("source", "pinned")):
        expected = dispatch(selection, cw, desktop)
        # A scheduled selection deliberately ignores artifact facts; its steps
        # see what dispatch saw.
        # The workspace-pin change class clears the cw and desktop facts in
        # the selection step (owner, 2026-10-24).
        pin_class = "|change_class_workspace_pin|" in selection
        facts = ("false", "false") if scheduled_only or pin_class else (cw, desktop)
        context = {
            **EVENTS[event],
            "needs.verification-selection.result": "success",
            # A pinned workspace dispatches no Kind workspace job.
            "needs.kind-workspace.result": "skipped" if kind_workspace == "pinned" else "success",
            "needs.verification-selection.outputs.kind_workspace_source": kind_workspace,
            "needs.kind-product.result": "success",
            "needs.kind-daemon.result": "success",
            "needs.kind-smokes.result": "success",
            # The packages shard runs the compile job's test archive; the
            # compile job is dispatched whenever the shards are, and reports
            # its workspace archive (no store is reachable here, so each
            # fetch is a miss that builds in place).
            "needs.rust-compile.result": "success",
            "needs.rust-compile.outputs.archive_sha256": "0" * 64,
            "needs.verification-selection.outputs.selection": selection,
            "needs.verification-selection.outputs.tested_tree_receipt": "fallback",
            "needs.verification-selection.outputs.superseded": "false",
            "needs.verification-selection.outputs.cw_package_selected": facts[0],
            "needs.verification-selection.outputs.desktop_package_selected": facts[1],
        }
        for name, value in expected.items():
            context[f"needs.verification-selection.outputs.{name}"] = value
        for job_id in WORK:
            dispatched = evaluate(jobs[job_id]["if"], context)
            work = job_work(job_id, context)
            if dispatched and not all(work):
                raise SystemExit(
                    f"{job_id} would start with no work for {selection} "
                    f"(cw={cw} desktop={desktop}): legs={work}")
            gated = [sorted(set(leg) & SELECTION_GATED[job_id]) for leg in work]
            if not dispatched and any(gated):
                raise SystemExit(
                    f"{job_id} has selected work but is not dispatched for {selection} "
                    f"(cw={cw} desktop={desktop}): {gated}")
        # The Rust checks run exactly once wherever the archives are built,
        # in their own parallel rust-checks job (BUILD_ONCE_CHECKS=false) on
        # main, PR, mq, and dispatch runs so downstream test jobs never wait
        # on clippy/Darwin checks (infra#1534, #7423).
        compile_started = evaluate(jobs["rust-compile"]["if"], context)
        checks_started = evaluate(jobs["rust-checks"]["if"], context)
        beside = env_value(jobs["rust-compile"]["env"]["BUILD_ONCE_CHECKS"], context)
        if beside != "false":
            raise SystemExit(f"the build runs the Rust checks beside its legs={beside}, expected false, on a {event}")
        if checks_started != compile_started:
            raise SystemExit(f"rust-checks started={checks_started}, expected {compile_started}, on a {event} for {selection}")
        compile_darwin = compile_started and any(
            step.get("name") == "Set up pinned Darwin C cross-check tools"
            and evaluate(step["if"], context) for step in jobs["rust-compile"]["steps"])
        checks_darwin = checks_started and any(
            step.get("name") == "Set up pinned Darwin C cross-check tools"
            and evaluate(step["if"], context) for step in jobs["rust-checks"]["steps"])
        wanted_darwin = (facts[0] == "true" or "|transport_pkg_codewire_local_vmm|" in selection) and compile_started
        if compile_darwin:
            raise SystemExit(f"rust-compile Darwin tools={compile_darwin} on a {event} for {selection}")
        if checks_darwin != wanted_darwin:
            raise SystemExit(f"rust-checks Darwin tools={checks_darwin} on a {event} for {selection}")
        # The Tooling job starts exactly when a Tooling family is selected.
        families = tooling_parts(selection)
        if evaluate(jobs["tooling"]["if"], context) != bool(families):
            raise SystemExit(f"tooling dispatch disagrees with its selected families {families} for {selection}")
        checked += 1

# A scheduled run dispatches the Kind builds and shards alone, whatever the
# artifact facts say, and an unchanged one dispatches nothing.
KIND_JOBS = {"kind-workspace", "kind-product", "kind-daemon", "kind-smokes", "edge-kind"}
scheduled = [selection for selection in realistic if "|scheduled|" in selection]
if sorted(scheduled) != ["|valid:v3|kind|scheduled|complete|", "|valid:v3|scheduled|complete|"]:
    raise SystemExit(f"scheduled selections are {scheduled}")
for selection in scheduled:
    for cw, desktop, kind_workspace in itertools.product(
            ("true", "false"), ("true", "false"), ("source", "pinned")):
        expected = dispatch(selection, cw, desktop)
        context = {
            **EVENTS["schedule"],
            "needs.verification-selection.result": "success",
            "needs.kind-workspace.result": "skipped" if kind_workspace == "pinned" else "success",
            "needs.verification-selection.outputs.kind_workspace_source": kind_workspace,
            "needs.kind-product.result": "success",
            "needs.kind-daemon.result": "success",
            "needs.kind-smokes.result": "success",
            # The packages shard runs the compile job's test archive; the
            # compile job is dispatched whenever the shards are, and reports
            # its workspace archive (no store is reachable here, so each
            # fetch is a miss that builds in place).
            "needs.rust-compile.result": "success",
            "needs.rust-compile.outputs.archive_sha256": "0" * 64,
            "needs.verification-selection.outputs.selection": selection,
            "needs.verification-selection.outputs.tested_tree_receipt": "fallback",
            "needs.verification-selection.outputs.superseded": "false",
            "needs.verification-selection.outputs.cw_package_selected": cw,
            "needs.verification-selection.outputs.desktop_package_selected": desktop,
        }
        for name, value in expected.items():
            context[f"needs.verification-selection.outputs.{name}"] = value
        started = {job_id for job_id in WORK if evaluate(jobs[job_id]["if"], context)}
        wanted = KIND_JOBS if "|kind|" in selection else set()
        if kind_workspace == "pinned":
            wanted = wanted - {"kind-workspace"}
        if started != wanted:
            raise SystemExit(f"a scheduled run with {selection} starts {sorted(started)}, "
                             f"not {sorted(wanted)} (cw={cw} desktop={desktop} kind={kind_workspace})")
        for job_id in started:
            if not all(job_work(job_id, context)):
                raise SystemExit(f"a scheduled run starts {job_id} with no work for {selection}")
        checked += 1
print(f"dispatched jobs always have work: {checked} event, selection and artifact combinations")

# Required verification takes the Rust checks' result from the parallel Rust
# checks job on every run (main, PR, mq, dispatch). A failed or missing check
# is never read as success.
checks_result = next(step for step in jobs["required-verification"]["steps"]
                     if step.get("name") == "Require capability groups")["env"]["VERIFICATION_RUST_CHECKS_RESULT"]
for compile_result in ("success", "failure", "cancelled", "skipped"):
    for rust_checks_result in ("success", "failure", "cancelled", "skipped"):
        main_ctx = {**EVENTS["push to main"], "needs.rust-compile.result": compile_result,
                    "needs.rust-checks.result": rust_checks_result}
        seen_main = env_value(checks_result, main_ctx)
        if seen_main != rust_checks_result:
            raise SystemExit(f"Required verification reads the Rust checks as {seen_main}, not {rust_checks_result}, on push to main")
        pr_ctx = {**EVENTS["pull request"], "needs.rust-compile.result": compile_result,
                  "needs.rust-checks.result": rust_checks_result}
        seen_pr = env_value(checks_result, pr_ctx)
        if seen_pr != rust_checks_result:
            raise SystemExit(f"Required verification reads the Rust checks as {seen_pr}, not {rust_checks_result}, on pull request")
print("Rust checks: once per build, in parallel Rust checks on main, PR, and mq")
PY
}
defer_slow_check check_job_work

run_deferred_checks
echo 'select-verification fixtures: OK'

# Preflight runs the fast compile for exactly the selections that make CI run
# its rust-compile job (the emitter's rust_transport expectation).
compile_tokens='rust rust_curated_locks transport transport_derp_contract'
grep -qF "selected_any ${compile_tokens}" "$ROOT/scripts/ci/select/emit-verification-matrices.sh" || {
  echo 'rust_transport expectation no longer uses the fast-compile token set' >&2
  exit 1
}
grep -qF "selection_has_any ${compile_tokens}; then" "$ROOT/scripts/dev/preflight.sh" || {
  echo 'preflight fast compile drifted from the CI rust-compile selection' >&2
  exit 1
}
