#!/usr/bin/env bash
# Focused automatic product-verification families. Toolchain setup belongs to
# the owning workflow job; this script is also callable for local diagnosis.
set -euo pipefail
# No step writes Python bytecode into the source tree, where a __pycache__
# would reach the next image context, which refuses it (#3071). A test of
# default bytecode behaviour clears this for its own child.
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
FAMILY="${1:-}"
SELECTION="${VERIFICATION_SELECTION:-|valid:v3|complete|}"
cd "$ROOT"
CARGO_TARGET_DIR="$(scripts/ci/verify/resolve-cargo-target-dir.sh "$ROOT")"
export CARGO_TARGET_DIR
CARGO_DEBUG_DIR="$CARGO_TARGET_DIR/debug"
# shellcheck source=scripts/ci/verify/local-rust-cache.sh
source "$ROOT/scripts/ci/verify/local-rust-cache.sh"
# shellcheck source=scripts/ci/verify/side-by-side.sh
source "$ROOT/scripts/ci/verify/side-by-side.sh"
# The product removes credential files with `shred -u`. Its default removal,
# wipesync, renames a file once per byte of its name and syncs the directory
# after every rename, so the script tests' synthetic credentials cost about
# 60,000 disk syncs per release family. On a CI disk where a sync is slow,
# those syncs set the release family's wall time: with a 10 ms flush, 464 s
# instead of 165 s. Every step here runs a shred that removes the same
# way without a sync per rename (--remove=wipe). It keeps every overwrite pass
# and its sync, and the name wipe. Tests that fake shred still put their own first.
use_test_shred() {
  local tools="$ROOT/.tmp/test-tools" real='' directory
  local -a directories=()
  IFS=: read -r -a directories <<<"$PATH"
  for directory in "${directories[@]}"; do
    if [ "$directory" != "$tools" ] && [ -x "$directory/shred" ]; then
      real="$directory/shred"
      break
    fi
  done
  [ -n "$real" ] || return 0
  mkdir -p "$tools"
  {
    printf '#!/bin/bash\n# Written by run-product-verification.sh (use_test_shred).\nreal=%q\n' "$real"
    cat <<'SHRED'
arguments=()
files=false
for argument in "$@"; do
  if [ "$files" = false ]; then
    case "$argument" in
      --) files=true ;;
      -u|--remove|--remove=wipesync) argument=--remove=wipe ;;
    esac
  fi
  arguments+=("$argument")
done
exec "$real" "${arguments[@]}"
SHRED
  } >"$tools/shred.$$"
  chmod 0755 "$tools/shred.$$"
  mv -f "$tools/shred.$$" "$tools/shred"
  PATH="$tools:$PATH"
  export PATH
}
use_test_shred
# Composition state is never accepted from a caller's environment.
RUST_COMPOSE_FORMAT=false
RUST_COMPOSE_FORMAT_DONE=false

selected() {
  [[ "$SELECTION" == *"|$1|"* ]]
}

install_bun_dependencies() {
  PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    bun install --frozen-lockfile --ignore-scripts
}

GO_MODULE_DIRS=(
  libs/gen-go
  libs/sdk-go
  tests/contract
)
GO_PACKAGE_PATTERNS=(
  ./libs/gen-go/...
  ./libs/sdk-go/...
  ./tests/contract/...
)

rust_package_args() {
  local prefix="$1" manifest dir token package
  local found=false
  RUST_PACKAGE_ARGS=()

  if [ "$prefix" = rust_pkg_ ] && selected rust_workspace; then
    RUST_PACKAGE_ARGS=(--workspace)
    return
  fi

  for manifest in crates/*/Cargo.toml; do
    dir="${manifest%/Cargo.toml}"
    token="${dir#crates/}"
    token="${token//-/_}"
    # The desktop crate is intentionally detached from the root workspace and
    # is verified by run_detached_desktop instead of Cargo's workspace runner.
    if [ "$prefix" = rust_pkg_ ] && [ "$token" = codewire_desktop ]; then
      continue
    fi
    if selected "${prefix}${token}"; then
      package="$(sed -nE 's/^name = "([^"]+)"/\1/p' "$manifest" | head -n 1)"
      [ -n "$package" ] || {
        echo "::error file=${manifest}::unable to determine Rust package name"
        exit 1
      }
      RUST_PACKAGE_ARGS+=( -p "$package" )
      found=true
    fi
  done

  if [ "$found" = false ]; then
    echo "::error::Rust verification selected without an affected package token"
    exit 1
  fi
}

# Compile once (infra#1632): with RUST_TEST_ARCHIVE set, the packages shard
# compiles nothing. It runs the selected packages' tests from that verified
# test archive, built by the run kind's build runner, with cargo-nextest:
# one run for the Rust and transport selections together. RUST_TEST_ARCHIVE is
# the archive file, or the folder fetch-test-archive.sh --extract unpacked it
# into while it downloaded.
RUST_ARCHIVE_FILTERS=()

run_rust_packages() {
  local prefix="$1" arg
  rust_package_args "$prefix"
  # The selector gives Rust and transport distinct package/feature graphs.
  # Preserve every generic invocation; only workspace formatting is shared.
  if [[ "${RUST_SKIP_FORMAT_CHECK:-}" != true ]] &&
      [[ "$RUST_COMPOSE_FORMAT" != true || "$RUST_COMPOSE_FORMAT_DONE" != true ]]; then
    cargo fmt --all --check || return $?
    RUST_COMPOSE_FORMAT_DONE=true
  fi
  if [ -n "${RUST_TEST_ARCHIVE:-}" ]; then
    for arg in "${RUST_PACKAGE_ARGS[@]}"; do
      case "$arg" in
        --workspace) RUST_ARCHIVE_FILTERS+=('all()') ;;
        -p) ;;
        *) RUST_ARCHIVE_FILTERS+=("package($arg)") ;;
      esac
    done
    return 0
  fi
  # Workspace clippy (default and all features, every target) runs once in the
  # fast compile job, which every Rust or transport selection also runs, and
  # this test build compiles and links each library and test target with the
  # binaries their integration tests run. A separate debug build of the same
  # graph would only repeat that work.
  cargo test --locked "${RUST_PACKAGE_ARGS[@]}" --all-targets || return $?
}

run_rust_archive_tests() {
  [ "${#RUST_ARCHIVE_FILTERS[@]}" -gt 0 ] || return 0
  [ -e "$RUST_TEST_ARCHIVE" ] || {
    echo "::error::the test archive $RUST_TEST_ARCHIVE is missing" >&2
    return 1
  }
  # The build runner's build folder, /ci-cache/build for every run
  # (build-once-tree.sh). Test binaries carry its paths
  # (the compile-time CARGO_MANIFEST_DIR and CARGO_BIN_EXE_*), so the checkout
  # and the extracted target folder go there. A metal guest runs as many tests
  # at once as its share of the host (cpu-share.sh) times
  # RUST_ARCHIVE_THREADS_PER_CORE (1 unless the job sets it); elsewhere the CI
  # profile's own count applies.
  local nextest="${RUST_TEST_NEXTEST:-cargo-nextest}" root share
  local per_core="${RUST_ARCHIVE_THREADS_PER_CORE:-1}"
  # shellcheck source=scripts/ci/setup/build-once-tree.sh
  source "$ROOT/scripts/ci/setup/build-once-tree.sh"
  root="$(build_once_tree)"
  # shellcheck source=scripts/ci/setup/cpu-share.sh
  source "$ROOT/scripts/ci/setup/cpu-share.sh"
  share="$(ci_cpu_share)"
  [[ "$per_core" =~ ^[1-4]$ ]] || {
    echo "::error::RUST_ARCHIVE_THREADS_PER_CORE=$per_core is not 1 to 4" >&2
    return 2
  }
  [ -z "$share" ] || share=$((share * per_core))
  local filter="" part status=0
  for part in "${RUST_ARCHIVE_FILTERS[@]}"; do
    filter="${filter:+$filter | }$part"
  done
  # The test binaries carry the build folder's paths. The source is a real
  # copy there of the tree the archive was built from (a pull request's
  # merged source, BUILD_SOURCE_DIR, place-build-source.sh; otherwise this
  # checkout), not a link: many tests check that their
  # paths' ancestry is real and owner-private, and compare canonical paths.
  # The target folder is extracted on the job's disk (a metal guest's
  # /ci-cache is its full warm cache), and the build path's target folder is
  # a real directory with a real tmp (CARGO_TARGET_TMPDIR) whose other
  # entries link into the extraction.
  local extract entry
  rm -rf -- "$root"
  mkdir -p "$root/targets/archive/tmp"
  if [ -n "${BUILD_SOURCE_DIR:-}" ]; then
    # Copy tracked files without duplicating .git's thousands of loose objects
    # across filesystems; link .git as the main/mq branch below already does.
    mkdir -p "$root/src"
    tar --exclude='./.git' -cf - -C "$BUILD_SOURCE_DIR" . | tar -xf - -C "$root/src"
    [ ! -e "$BUILD_SOURCE_DIR/.git" ] || ln -s "$BUILD_SOURCE_DIR/.git" "$root/src/.git"
  else
    # Match pull requests' source layout without copying .git objects or target/
    # across filesystems on main/mq runs; link .git so tests calling git
    # ls-files (e.g. codewire-cw-release) still see the repository metadata.
    mkdir -p "$root/src"
    tar --exclude='./.git' --exclude='./target' --exclude='./.tmp' \
      -cf - -C "$ROOT" . | tar -xf - -C "$root/src"
    [ ! -e "$ROOT/.git" ] || ln -s "$ROOT/.git" "$root/src/.git"
  fi
  if [ -d "$RUST_TEST_ARCHIVE" ]; then
    # fetch-test-archive.sh --extract unpacked it as it downloaded, and
    # reported it ready only once its bytes hashed to the digest.
    extract="$RUST_TEST_ARCHIVE"
    [ -f "$extract/target/nextest/binaries-metadata.json" ] || {
      echo "::error::$RUST_TEST_ARCHIVE holds no extracted test archive" >&2
      return 1
    }
  else
    extract="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/rust-archive-tests.XXXXXX")"
    "$nextest" nextest run --archive-file "$RUST_TEST_ARCHIVE" \
      --workspace-remap "$root/src" --extract-to "$extract" \
      -E 'none()' --no-tests=pass >/dev/null || {
        status=$?
        df -h "$extract" "$root" >&2 || true
        return "$status"
      }
  fi
  for entry in "$extract/target"/*; do
    [ "${entry##*/}" = tmp ] || ln -s "$entry" "$root/targets/archive/${entry##*/}"
  done
  # Flush only the extraction and build filesystems (not unrelated VM disks
  # such as Docker overlays or Postgres): tests that sync a filesystem within a
  # deadline (the guest probe's workspace install) would otherwise wait on
  # gigabytes of fresh pages.
  sync -f "$root" "$extract"
  echo "[rust-archive-tests] filter: $filter${RUST_TEST_PARTITION:+ partition: $RUST_TEST_PARTITION}"
  (
    cd "$root/src"
    "$nextest" nextest run \
      --binaries-metadata "$root/targets/archive/nextest/binaries-metadata.json" \
      --cargo-metadata "$root/targets/archive/nextest/cargo-metadata.json" \
      --target-dir-remap "$root/targets/archive" --workspace-remap "$root/src" \
      --profile ci --no-tests=pass -E "$filter" \
      ${share:+--test-threads "$share"} \
      ${RUST_TEST_PARTITION:+--partition "$RUST_TEST_PARTITION"}
  ) || status=$?
  rm -rf -- "$root" "$extract"
  return "$status"
}

# rust_packages_shard_covers PACKAGE: the Rust / transport packages shard runs
# PACKAGE's tests in this same run. It runs run_rust whenever rust is
# selected, and its packages are rust_package_args': the workspace, or each
# crate whose rust_pkg_ token is selected. A family that would run a package's
# tests again skips them only then (main run 23329: the shard ran every one of
# Standard's codewire-proto, codewire-admin-proto and codewire-dashboard-web
# tests, by name); otherwise it runs them itself.
rust_packages_shard_covers() {
  local token="${1//-/_}"
  selected rust || return 1
  selected rust_workspace || selected "rust_pkg_${token}"
}

# Rust/transport verification runs as parallel CI shards: packages (the
# selected package graphs), features (explicit feature graphs), and local-vmm
# (VM fixtures, guest probe, DERP contract and desktop, which need the extra
# toolchains). "all", the default, runs every shard in order as one job.
rust_shard() {
  [ "${RUST_TRANSPORT_SHARD:-all}" = all ] || [ "${RUST_TRANSPORT_SHARD:-all}" = "$1" ]
}

# Compile once (infra#1632): the features and local-vmm shards split into
# stages, so a pull request compiles them on the build runner and its test
# jobs compile nothing. RUST_SHARD_STAGE:
# - all (the default, and a main push): every step, with Cargo, as one job.
# - checks (build runner): what compiles but tests nothing: feature-graph
#   lints and checks, the Darwin cross-check, the static guest's
#   reproducibility proof, the desktop check and package dry run.
# - archives (build runner): each test step's `cargo test` becomes `cargo
#   nextest archive` of the same package, features and targets, into
#   RUST_SHARD_ARCHIVES/<key>.tar.zst.
# - tests (test job): every test step, each Cargo test run from its archive
#   in RUST_SHARD_ARCHIVES with cargo-nextest (RUST_TEST_NEXTEST); the
#   script and fixture tests that compile no Rust run here as before.
# Nextest runs no doctests; a main push still runs them with cargo test.
RUST_SHARD_STAGE="${RUST_SHARD_STAGE:-all}"

check_shard_stage() {
  case "$RUST_SHARD_STAGE" in
    all) return 0 ;;
    checks|archives|tests) ;;
    *)
      echo "::error::unknown RUST_SHARD_STAGE: $RUST_SHARD_STAGE" >&2
      return 2
      ;;
  esac
  case "${RUST_TRANSPORT_SHARD:-all}" in
    features|local-vmm) ;;
    *)
      echo "::error::RUST_SHARD_STAGE=$RUST_SHARD_STAGE needs RUST_TRANSPORT_SHARD features or local-vmm" >&2
      return 2
      ;;
  esac
  if [ "$RUST_SHARD_STAGE" != checks ] && [ ! -d "${RUST_SHARD_ARCHIVES:-}" ]; then
    echo "::error::RUST_SHARD_STAGE=$RUST_SHARD_STAGE needs the RUST_SHARD_ARCHIVES folder" >&2
    return 2
  fi
}

# shard_stage STAGE: whether this run takes STAGE's steps.
shard_stage() {
  [ "$RUST_SHARD_STAGE" = all ] || [ "$RUST_SHARD_STAGE" = "$1" ]
}

# shard_test KEY NEXTEST_SELECTION BUILD_ARGS... [-- CARGO_TEST_ARGS...]
# One Cargo test step. BUILD_ARGS choose the package, features and targets;
# CARGO_TEST_ARGS are cargo test's name filter and harness arguments, and
# NEXTEST_SELECTION is the same choice for cargo-nextest (split on spaces).
# RUST_SHARD_WORKSPACE names a detached workspace, relative to the root.
# RUST_SHARD_RUN_IN names a command (split on spaces) the tests run inside,
# such as run-in-public-netns.sh ADDRESS --; the build stays outside it.
shard_test() {
  local key="$1" selection="$2" arg
  local -a build=() filter=() selection_args=() run_in=()
  # Counted so a shard that selects no test step can say so (run_rust).
  SHARD_TESTS=$(( ${SHARD_TESTS:-0} + 1 ))
  read -r -a run_in <<< "${RUST_SHARD_RUN_IN:-}"
  shift 2
  while [ "$#" -gt 0 ]; do
    arg="$1"
    shift
    if [ "$arg" = -- ]; then
      # Keep the separator: what follows it belongs to the test binary
      # (--ignored, --exact, names), not to cargo.
      filter=(-- "$@")
      break
    fi
    build+=("$arg")
  done
  case "$RUST_SHARD_STAGE" in
    all)
      if [ "${#run_in[@]}" -gt 0 ]; then
        cargo test --locked "${build[@]}" --no-run || return $?
        "${run_in[@]}" cargo test --locked --offline "${build[@]}" "${filter[@]}"
      else
        cargo test --locked "${build[@]}" "${filter[@]}"
      fi
      ;;
    archives)
      if [ "${SHARD_USE_WORKSPACE_ARCHIVE:-false}" = true ]; then
        return 0
      fi
      [ ! -e "$RUST_SHARD_ARCHIVES/$key.tar.zst" ] && [[ " ${SHARD_QUEUED_KEYS[*]-} " != *" $key "* ]] || {
        echo "::error::two test steps share the archive $key" >&2
        return 2
      }
      if [ "${SHARD_ARCHIVE_QUEUE:-}" = true ]; then
        SHARD_QUEUED_KEYS+=("$key")
        SHARD_QUEUED_BUILDS+=("$(printf '%q ' "${build[@]}")")
        return 0
      fi
      cargo nextest archive --locked "${build[@]}" \
        --archive-file "$RUST_SHARD_ARCHIVES/$key.tar.zst"
      ;;
    tests)
      read -r -a selection_args <<< "$selection"
      run_shard_archive "$key" "${selection_args[@]}"
      ;;
    checks) return 0 ;;
  esac
}

# The features shard's archives build in batches side by side, each batch in
# a Cargo target folder of its own (#5146): one after another in one folder,
# its five steps took 339 s, the build's longest leg once the runtime plane
# split (credential-broker-platform 118 s, server-core-kubernetes-identity
# 107, cli-bin-host-interface-refusal 74, credential-service-enrollment 29,
# client-ffi-swift-bindings 2). A step not named here builds in the leg's own
# folder. The batches keep their folders warm by name, as compile_batches'
# do (run-integration-verification.sh), targets/features/batch-NAME
# (build-once.sh).
SHARD_ARCHIVE_QUEUE=false

# shard_archive_batch KEY: the batch that builds KEY's archive.
shard_archive_batch() {
  case "$1" in
    credential-broker-platform) echo credential-broker ;;
    server-core-kubernetes-identity) echo server-core ;;
    cli-bin-host-interface-refusal|credential-service-enrollment|daemon-stock-gh) echo cli-bin ;;
    *) echo leg ;;
  esac
}

# build_shard_archive_batches: every archive shard_test queued, each batch at
# once in its own folder, the leg's batch in CARGO_TARGET_DIR itself.
build_shard_archive_batches() {
  local index batch dir status failed=false logs
  local -a batches=() pids=()
  if [ "${#SHARD_QUEUED_KEYS[@]}" -eq 0 ]; then
    SHARD_ARCHIVE_QUEUE=false
    return 0
  fi
  : "${CARGO_TARGET_DIR:?the features archives need CARGO_TARGET_DIR}"
  local -A members=()
  for index in "${!SHARD_QUEUED_KEYS[@]}"; do
    batch="$(shard_archive_batch "${SHARD_QUEUED_KEYS[$index]}")"
    [ -n "${members[$batch]+set}" ] || batches+=("$batch")
    members[$batch]+="$index "
  done
  logs="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/shard-archive-batches.XXXXXX")"
  for batch in "${batches[@]}"; do
    local -a size_args=()
    if [ "$batch" = leg ]; then
      dir="$CARGO_TARGET_DIR"
      # The leg's folder holds the batches' folders: its size leaves them out.
      size_args=(--exclude="$CARGO_TARGET_DIR/batch-*")
    else
      dir="$CARGO_TARGET_DIR/batch-$batch"
    fi
    (
      started=$SECONDS
      # The folder by its last name only: a full path in the log reads as a
      # folder to wipe on a corrupt output (build-once.sh).
      echo "[build batch] $batch: start (folder ${dir##*/})"
      export CARGO_TARGET_DIR="$dir"
      # `|| exit`, not set -e, which a caller's `if` or `||` turns off here.
      for index in ${members[$batch]}; do
        eval "cargo nextest archive --locked ${SHARD_QUEUED_BUILDS[$index]}" \
          '--archive-file "$RUST_SHARD_ARCHIVES/${SHARD_QUEUED_KEYS[$index]}.tar.zst"' || exit $?
      done
      # Its folder's size sizes the build disk (build-once.sh bound_targets).
      echo "[build batch] $batch: finish (elapsed_seconds=$((SECONDS - started)) folder_size=$(
        du -sh "${size_args[@]}" "$dir" 2>/dev/null | cut -f1))"
    ) > "$logs/$batch.log" 2>&1 &
    pids+=("$!")
  done
  for index in "${!batches[@]}"; do
    batch="${batches[$index]}"
    status=0
    wait "${pids[$index]}" || status=$?
    cat "$logs/$batch.log"
    if [ "$status" -ne 0 ]; then
      echo "::error::the features $batch build batch failed (status $status)"
      failed=true
    fi
  done
  rm -rf -- "$logs"
  SHARD_ARCHIVE_QUEUE=false SHARD_QUEUED_KEYS=() SHARD_QUEUED_BUILDS=()
  [ "$failed" = false ]
}

# Feature-graph checks (RUST_SHARD_STAGE=checks) run their independent Cargo
# invocations in bounded parallel batches, each in its own target folder inside
# CARGO_TARGET_DIR (clippy_features/batch-*), sharing build-once.sh's jobserver
# (#3013). Running them serially in one folder took 350-694 s on full Rust PRs.
FEATURE_CHECK_QUEUE=false
FEATURE_CHECK_NAMES=()
FEATURE_CHECK_CMDS=()

queue_feature_check_batch() {
  local batch="$1" cmd="$2"
  if [ "${FEATURE_CHECK_QUEUE:-false}" = true ]; then
    FEATURE_CHECK_NAMES+=("$batch")
    FEATURE_CHECK_CMDS+=("$cmd")
    return 0
  fi
  eval "$cmd"
}

run_feature_check_batches() {
  local index batch dir status failed=false logs max_parallel active=0
  local -a batches=() pids=()
  if [ "${#FEATURE_CHECK_NAMES[@]}" -eq 0 ]; then
    FEATURE_CHECK_QUEUE=false
    return 0
  fi
  : "${CARGO_TARGET_DIR:?feature-graph checks need CARGO_TARGET_DIR}"
  max_parallel="${CODEWIRE_FEATURE_CHECK_MAX_PARALLEL:-4}"
  [[ "$max_parallel" =~ ^[1-9][0-9]*$ ]] || max_parallel=4
  local -A members=()
  for index in "${!FEATURE_CHECK_NAMES[@]}"; do
    batch="${FEATURE_CHECK_NAMES[$index]}"
    [ -n "${members[$batch]+set}" ] || batches+=("$batch")
    members[$batch]+="$index "
  done
  logs="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/feature-check-batches.XXXXXX")"
  for batch in "${batches[@]}"; do
    while [ "$active" -ge "$max_parallel" ]; do
      wait -n 2>/dev/null || true
      active=$((active - 1))
    done
    local -a size_args=()
    if [ "$batch" = leg ]; then
      dir="$CARGO_TARGET_DIR"
      size_args=(--exclude="$CARGO_TARGET_DIR/batch-*")
    else
      dir="$CARGO_TARGET_DIR/batch-$batch"
    fi
    (
      started=$SECONDS
      echo "[feature-check batch] $batch: start (folder ${dir##*/})"
      export CARGO_TARGET_DIR="$dir"
      for index in ${members[$batch]}; do
        eval "${FEATURE_CHECK_CMDS[$index]}" || exit $?
      done
      echo "[feature-check batch] $batch: finish (elapsed_seconds=$((SECONDS - started)) folder_size=$(
        du -sh "${size_args[@]}" "$dir" 2>/dev/null | cut -f1))"
    ) > "$logs/$batch.log" 2>&1 < /dev/null &
    pids+=("$!")
    active=$((active + 1))
  done
  for index in "${!batches[@]}"; do
    batch="${batches[$index]}"
    status=0
    wait "${pids[$index]}" || status=$?
    cat "$logs/$batch.log"
    if [ "$status" -ne 0 ]; then
      echo "::error::the feature-graph check batch $batch failed (status $status)"
      failed=true
    fi
  done
  rm -rf -- "$logs"
  FEATURE_CHECK_QUEUE=false FEATURE_CHECK_NAMES=() FEATURE_CHECK_CMDS=()
  [ "$failed" = false ]
}

# public_netns_available: this job can make a user and network namespace.
public_netns_available() {
  command -v unshare >/dev/null 2>&1 && unshare -rn true 2>/dev/null
}

# #2614 against a real interface: a broker sent the host's addresses refuses
# a connection to one. The test needs an interface holding a public address,
# which only a private network namespace can give it
# (run-in-public-netns.sh). A job that cannot make one says so; local
# qualification on a host that can runs it.
run_host_interface_refusal() {
  if [ "$RUST_SHARD_STAGE" != archives ] && shard_stage tests && ! public_netns_available; then
    echo '::notice::the egress broker host-interface refusal did not run: this job cannot make a user and network namespace (unshare -rn)'
    return 0
  fi
  RUST_SHARD_RUN_IN="scripts/ci/verify/run-in-public-netns.sh 1.1.1.1 --" \
    SHARD_USE_WORKSPACE_ARCHIVE=true \
    shard_test cli-bin-host-interface-refusal \
    '--run-ignored only -E package(codewire-cli-bin)&test(=a_connection_to_the_hosts_own_interface_address_is_refused)' \
    -p codewire-cli-bin --test native_egress_broker -- --ignored --exact \
    a_connection_to_the_hosts_own_interface_address_is_refused
}

# The daemon's authenticated credential ingress with the stock gh the
# workspace image ships (fetch-pinned-gh.sh reads the image's pin).
run_daemon_stock_gh() {
  local gh_dir="" status=0
  if shard_stage tests; then
    gh_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/stock-gh.XXXXXX")"
    scripts/ci/setup/fetch-pinned-gh.sh "$gh_dir" || { rm -rf -- "$gh_dir"; return 1; }
  fi
  CODEWIRE_TEST_GH_BIN="${gh_dir:+$gh_dir/gh}" SHARD_USE_WORKSPACE_ARCHIVE=true shard_test daemon-stock-gh \
    '--run-ignored only -E package(codewire-daemon)&test(=credential_bridge::tests::stock_gh_rest_and_graphql_use_authenticated_unix_ingress)' \
    -p codewire-daemon --lib -- --ignored --exact \
    credential_bridge::tests::stock_gh_rest_and_graphql_use_authenticated_unix_ingress || status=$?
  [ -z "$gh_dir" ] || rm -rf -- "$gh_dir"
  return "$status"
}

# The archives' build folder (build-once.sh). As for the packages shard, the
# test binaries carry its paths (CARGO_MANIFEST_DIR, CARGO_BIN_EXE_*,
# CARGO_TARGET_TMPDIR): the source is a real copy of this checkout there, and
# each archive's build target folder links into its extraction.
SHARD_ARCHIVE_SOURCE_READY=false

# The build runner's build folder, /ci-cache/build (build-once-tree.sh).
shard_archive_root() {
  # shellcheck source=scripts/ci/setup/build-once-tree.sh
  source "$ROOT/scripts/ci/setup/build-once-tree.sh"
  build_once_tree
}

shard_archive_cleanup() {
  [ "$SHARD_ARCHIVE_SOURCE_READY" = true ] || return 0
  rm -rf -- "$(shard_archive_root)" "${SHARD_ARCHIVE_EXTRACT:-}"
}

# extract_shard_archive KEY: extract one archive and link its build target
# folder to the extraction, whose target folder it sets in
# SHARD_ARCHIVE_TARGET (a variable, not output: the first call also records
# the source copy for cleanup in this shell).
extract_shard_archive() {
  local key="$1" archive="$RUST_SHARD_ARCHIVES/$1.tar.zst" root
  root="$(shard_archive_root)"
  local nextest="${RUST_TEST_NEXTEST:-cargo-nextest}" workspace="${RUST_SHARD_WORKSPACE:-.}"
  local extract target entry extract_key="$key"
  if [ ! -f "$archive" ] && [ "${SHARD_USE_WORKSPACE_ARCHIVE:-false}" = true ] \
      && [ -f "$RUST_SHARD_ARCHIVES/archive.tar.zst" ]; then
    archive="$RUST_SHARD_ARCHIVES/archive.tar.zst"
    extract_key=archive
    if [ -n "${SHARD_WORKSPACE_ARCHIVE_TARGET:-}" ]; then
      SHARD_ARCHIVE_TARGET="$SHARD_WORKSPACE_ARCHIVE_TARGET"
      return 0
    fi
  fi
  [ -f "$archive" ] || {
    echo "::error::no $key test archive; the build runner built none for this selection" >&2
    return 1
  }
  if [ "$SHARD_ARCHIVE_SOURCE_READY" != true ]; then
    rm -rf -- "$root"
    mkdir -p "$root"
    cp -a --reflink=auto "${BUILD_SOURCE_DIR:-$ROOT}/." "$root/src" || return 1
    SHARD_ARCHIVE_EXTRACT="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/rust-shard-archives.XXXXXX")"
    SHARD_ARCHIVE_SOURCE_READY=true
    trap shard_archive_cleanup EXIT
  fi
  extract="$SHARD_ARCHIVE_EXTRACT/$extract_key"
  rm -rf -- "$extract"
  mkdir -p "$extract"
  "$nextest" nextest run --archive-file "$archive" \
    --workspace-remap "$root/src/$workspace" --extract-to "$extract" \
    -E 'none()' --no-tests=pass >/dev/null || return 1
  target="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["target_directory"])' \
    "$extract/target/nextest/cargo-metadata.json")" || return 1
  [[ "$target" == "$root"/targets/* ]] || {
    echo "::error::the $key archive was built in $target, not under $root/targets" >&2
    return 1
  }
  rm -rf -- "$target"
  mkdir -p "$target/tmp" || return 1
  for entry in "$extract/target"/*; do
    [ "${entry##*/}" = tmp ] || ln -s "$entry" "$target/${entry##*/}" || return 1
  done
  # Only the guest-probe kernel fixtures sync a filesystem under a tight
  # deadline (see run_rust_archive_tests); scope the flush to those archives
  # and their filesystems instead of a global sync on every feature shard.
  case "$key" in
    guest-probe-*) sync -f "$root" "$extract" ;;
  esac
  SHARD_ARCHIVE_TARGET="$extract/target"
  if [ "$extract_key" = archive ]; then
    SHARD_WORKSPACE_ARCHIVE_TARGET="$SHARD_ARCHIVE_TARGET"
  fi
}

# run_shard_archive KEY NEXTEST_ARGS...: run one archive's selected tests.
run_shard_archive() {
  local key="$1" root workspace="${RUST_SHARD_WORKSPACE:-.}" target
  root="$(shard_archive_root)"
  local -a profile=(--profile ci)
  shift
  extract_shard_archive "$key" || return 1
  target="$SHARD_ARCHIVE_TARGET"
  # The CI profile (.config/nextest.toml) belongs to the root workspace; a
  # detached workspace runs with nextest's defaults, like cargo test.
  [ "$workspace" = . ] || profile=()
  echo "[rust-shard-archive] $key: $*"
  local -a run_in=()
  read -r -a run_in <<< "${RUST_SHARD_RUN_IN:-}"
  (
    cd "$root/src/$workspace"
    "${run_in[@]}" "${RUST_TEST_NEXTEST:-cargo-nextest}" nextest run \
      --binaries-metadata "$target/nextest/binaries-metadata.json" \
      --cargo-metadata "$target/nextest/cargo-metadata.json" \
      --target-dir-remap "$target" --workspace-remap "$root/src/$workspace" \
      "${profile[@]}" --no-tests=fail "$@"
  )
}

run_rust_transport() {
  if ! selected rust && ! selected transport; then
    echo '::error::Rust/transport composition selected without either capability' >&2
    return 1
  fi
  case "${RUST_TRANSPORT_SHARD:-all}" in
    all|packages|features|local-vmm) ;;
    *)
      echo "::error::unknown RUST_TRANSPORT_SHARD: ${RUST_TRANSPORT_SHARD}" >&2
      return 2
      ;;
  esac
  RUST_COMPOSE_FORMAT=true
  RUST_COMPOSE_FORMAT_DONE=false
  if selected rust; then
    run_rust
  fi
  if selected transport; then
    run_transport
  fi
  if rust_shard packages; then
    run_rust_archive_tests
  fi
}

run_detached_desktop() {
  local manifest="crates/codewire-desktop/Cargo.toml"
  local desktop_target_dir="${CODEWIRE_DESKTOP_CARGO_TARGET_DIR:-$CARGO_TARGET_DIR}"
  check_shard_stage || return $?
  if shard_stage tests; then
    CARGO_TARGET_DIR="$desktop_target_dir" cargo fmt --manifest-path "$manifest" --check
  fi
  if shard_stage checks; then
    CARGO_TARGET_DIR="$desktop_target_dir" cargo check --locked --manifest-path "$manifest"
  fi
  CARGO_TARGET_DIR="$desktop_target_dir" RUST_SHARD_WORKSPACE=crates/codewire-desktop \
    shard_test desktop '' --manifest-path "$manifest"
  if shard_stage checks; then
    CARGO_TARGET_DIR="$desktop_target_dir" \
      scripts/ci/release/package-codewire-desktop.sh --dry-run 0.0.0-ci
  fi
}

has_root_rust_selection() {
  local manifest dir token
  if selected rust_workspace; then
    return 0
  fi
  for manifest in crates/*/Cargo.toml; do
    dir="${manifest%/Cargo.toml}"
    token="${dir#crates/}"
    token="${token//-/_}"
    [ "$token" = codewire_desktop ] && continue
    if selected "rust_pkg_${token}"; then
      return 0
    fi
  done
  return 1
}

run_verification_shell_syntax() {
  local candidate
  for candidate in \
      .githooks/pre-push \
      scripts/dev/preflight.sh \
      scripts/dev/install-hooks.sh \
      scripts/ci/select/select-verification.sh \
      scripts/ci/receipts/verify-release-tag-receipt.sh \
      scripts/ci/tests/test-select-verification.sh \
      scripts/ci/tests/test-verify-release-tag-receipt.sh \
      scripts/ci/tests/test-pre-push-worktree.sh \
      scripts/ci/tests/test-push-check-policy-guards.sh \
      scripts/ci/verify/integration-postgres.sh \
      scripts/ci/verify/run-product-verification.sh \
      scripts/ci/verify/check-darwin-cross.sh \
      scripts/ci/tests/test-darwin-cross-check.sh \
      scripts/ci/verify/check-curated-rust-locks.sh \
      scripts/ci/tests/test-curated-rust-locks.sh \
      scripts/ci/verify/run-integration-verification.sh \
      scripts/ci/tests/test-integration-postgres.sh \
      scripts/ci/verify/rust-stack-rehearsal.sh; do
    if [ -f "$candidate" ]; then
      bash -n "$candidate"
    fi
  done
  if [ -d scripts/runtime ]; then
    find scripts/runtime -type f -name '*.sh' -exec bash -c '
      for candidate; do
        bash -n "$candidate" || exit "$?"
      done
    ' bash {} +
  fi
}

# A pull request names its base, and a push to main the newest main commit
# main CI verified (the base its selection compared with): ShellCheck then
# covers only the scripts changed since. Without a base (an unverified main
# base, a dispatch, local) it covers every script.
run_shell_policy() {
  scripts/ci/verify/check-shell-scripts.sh --self-test
  if [ -n "${CODEWIRE_SHELL_POLICY_BASE:-}" ]; then
    scripts/ci/verify/check-shell-scripts.sh --changed-since "$CODEWIRE_SHELL_POLICY_BASE"
  else
    scripts/ci/verify/check-shell-scripts.sh
  fi
}

isolate_kind_fixture_environment() {
  local key
  # Fixtures own synthetic selectors and endpoints. They must not discover a
  # caller's live profile, private context, artifact paths or lock descriptors.
  # Unsetting descriptor names leaves the parent's open descriptions locked.
  for key in ${!KIND_@}; do
    unset "$key"
  done
  unset CLUSTER KEEP_KIND_CLUSTER KUBECONFIG KUBE_CONTEXT RUN_DIR CARGO_CI_DIR
}

# CI runs the parts side by side, as local merge qualification does. The first
# part streams; the others' output follows as each finishes. The first failed
# part stops the others and fails policy core (owner, 2026-10-25, #3013);
# VERIFICATION_KEEP_GOING=1 lets every part finish and report first.
run_policy_core() {
  local part index first='' status failed='' work ended remaining
  local -a parts=() logs=() pids=()
  local -A ended_parts=()
  while IFS= read -r part; do
    [ "$part" = policy-shell ] || parts+=("$part")
  done < <(policy_parts)
  work="$(mktemp -d)"
  # Each part reports its end on this queue, as run_side_by_side's commands
  # do: the family learns of a failure at once and never waits on a job the
  # shell has already reaped (wait -n -p failed so when a part ended first).
  mkfifo "$work/ended"
  exec {ended}<>"$work/ended"
  local planner_separate=0
  for part in "${parts[@]}"; do
    [ "$part" != policy-planner-tests ] || planner_separate=1
  done
  for index in "${!parts[@]}"; do
    part="${parts[$index]}"
    if [ -z "$first" ]; then
      first="$part"
      logs+=('')
    else
      logs+=("$work/$index.log")
    fi
    (
      exec {ended}>&-
      # Not a condition: the part keeps errexit.
      set +e
      if [ -z "${logs[$index]}" ]; then
        (set -e; POLICY_PLANNER_TESTS_SEPARATE="$planner_separate" run_policy_part "${parts[$index]}")
      else
        (set -e; POLICY_PLANNER_TESTS_SEPARATE="$planner_separate" run_policy_part "${parts[$index]}") >"${logs[$index]}" 2>&1
      fi
      printf '%s %s\n' "$index" "$?" >"$work/ended"
    ) &
    pids[index]=$!
  done
  remaining="${#parts[@]}"
  while [ "$remaining" -gt 0 ]; do
    read -r index status <&"$ended"
    remaining=$((remaining - 1))
    ended_parts[$index]=1
    if [ -n "${logs[$index]}" ]; then
      printf '=== %s (ran beside %s) ===\n' "${parts[$index]}" "$first"
      cat "${logs[$index]}"
    fi
    [ "$status" -eq 0 ] || failed="${failed} ${parts[$index]} exited ${status};"
    if [ -n "$failed" ] && [ "${VERIFICATION_KEEP_GOING:-0}" != 1 ]; then
      local -a stopping=()
      for index in "${!parts[@]}"; do
        [ -n "${ended_parts[$index]:-}" ] || stopping+=("${pids[$index]}")
      done
      [ "${#stopping[@]}" -eq 0 ] || stop_side_by_side "${stopping[@]}"
      for index in "${!parts[@]}"; do
        [ -n "${ended_parts[$index]:-}" ] || printf '=== %s stopped, when policy core failed ===\n' "${parts[$index]}"
      done
      break
    fi
  done
  # A part that ended while the others stopped still reports on the queue,
  # so it stays open until every part has been waited for.
  wait "${pids[@]}" 2>/dev/null || true
  exec {ended}>&-
  rm -rf -- "$work"
  if [ -n "$failed" ]; then
    printf 'policy core failed:%s\n' "$failed" >&2
    return 1
  fi
}

# Repository rules run on every pull request and every push to main: the
# private-content tree scan, every repo_checks rule and the guards that read
# product source (#3119 A6). Every step is independent and keeps no state
# outside its own scratch directory; run_side_by_side runs them side by side.
# The two slowest repository-check self-tests (#3119 L1) run when the checks
# change, as the selector's repo_check_self_tests says; the checks themselves
# always run. A selection without repo_check_self_tests_omittable keeps them.
repo_check_self_test_flag() {
  if selected repo_check_self_tests || ! selected repo_check_self_tests_omittable; then
    printf '%s\n' --self-test
  fi
}

run_repo_rules() {
  (
  isolate_kind_fixture_environment
  # The steps below read it when run_side_by_side evaluates them.
  # shellcheck disable=SC2034
  repo_check_self_test="$(repo_check_self_test_flag)"
  # The slowest rules come first, so the runner's bound never queues them.
  run_side_by_side <<'STEPS'
  python3 scripts/checks/repo_checks.py permanent-raw-surface $repo_check_self_test
  python3 scripts/checks/repo_checks.py epoch-material-cache-owner $repo_check_self_test
  scripts/ci/tests/test-openbao-only-secret-authority.sh
  run_verification_shell_syntax
  scripts/ci/tests/test-go-source-ownership.sh
  scripts/ci/verify/check-rust-toolchain.sh
  scripts/ci/tests/test-rust-owned-fixtures.sh
  python3 -B scripts/ci/tests/test-runtime-profile.py
  python3 -I -B scripts/ci/tests/test-ci-speed-guards.py
  python3 -I -B scripts/ci/tests/test-no-debug-timing-assertions.py
  scripts/ci/tests/test-admin-proto-boundary.sh
  python3 scripts/checks/repo_checks.py license-map
  python3 scripts/checks/repo_checks.py egress-manifests --self-test
  python3 scripts/checks/repo_checks.py egress-manifests
  python3 scripts/checks/repo_checks.py tracked-symlinks --self-test
  python3 scripts/checks/repo_checks.py tracked-symlinks
  python3 scripts/checks/repo_checks.py kind-suite-rows --self-test
  python3 scripts/checks/repo_checks.py kind-suite-rows
  python3 scripts/checks/repo_checks.py journey-paths --self-test
  python3 scripts/checks/repo_checks.py journey-paths
  python3 scripts/checks/repo_checks.py credential-words --self-test
  python3 scripts/checks/repo_checks.py credential-words
  python3 scripts/checks/repo_checks.py design-tokens --self-test
  python3 scripts/checks/repo_checks.py live-state --self-test
  python3 scripts/checks/repo_checks.py identity-free-workspace --self-test
  python3 scripts/checks/repo_checks.py workspace-image-pin --self-test
  python3 scripts/checks/repo_checks.py workspace-image-pin
  python3 scripts/checks/repo_checks.py kube-tls-backend --self-test
  python3 scripts/checks/repo_checks.py kube-tls-backend
  python3 scripts/checks/repo_checks.py curve25519-dalek-backend --self-test
  python3 scripts/checks/repo_checks.py curve25519-dalek-backend
  python3 scripts/checks/repo_checks.py zbus-floor --self-test
  python3 scripts/checks/repo_checks.py zbus-floor
  python3 scripts/checks/repo_checks.py rsa-floor --self-test
  python3 scripts/checks/repo_checks.py rsa-floor
  python3 scripts/checks/repo_checks.py cargo-lock-integrity --self-test
  python3 scripts/checks/repo_checks.py cargo-lock-integrity
  python3 scripts/checks/repo_checks.py sqlx-sqlite-unused --self-test
  python3 scripts/checks/repo_checks.py sqlx-sqlite-unused
  python3 scripts/checks/repo_checks.py revocation-log-writers --self-test
  python3 scripts/checks/repo_checks.py revocation-log-writers
  python3 scripts/checks/repo_checks.py sandbox-audit-writers --self-test
  python3 scripts/checks/repo_checks.py sandbox-audit-writers
  python3 scripts/checks/repo_checks.py orchestration-layer-boundary --self-test
  python3 scripts/checks/repo_checks.py orchestration-layer-boundary
  python3 scripts/checks/repo_checks.py bearer-refused-reason --self-test
  python3 scripts/checks/repo_checks.py bearer-refused-reason
  python3 scripts/checks/repo_checks.py user-token-deletes --self-test
  python3 scripts/checks/repo_checks.py user-token-deletes
  python3 scripts/checks/repo_checks.py key-method-classes --self-test
  python3 scripts/checks/repo_checks.py key-method-classes
  python3 scripts/checks/repo_checks.py workspace-lints --self-test
  python3 scripts/checks/repo_checks.py workspace-lints
  python3 scripts/checks/repo_checks.py image-patch-paths --self-test
  python3 scripts/checks/repo_checks.py image-patch-paths
  python3 scripts/checks/repo_checks.py image-vulnerability-exceptions --self-test
  python3 scripts/checks/repo_checks.py image-vulnerability-exceptions
  python3 scripts/checks/repo_checks.py os-splits --self-test
  python3 scripts/checks/repo_checks.py os-splits
  scripts/ci/release/check-mirror-content.sh --tree
  python3 scripts/checks/repo_checks.py database-pools --self-test
  python3 scripts/checks/repo_checks.py database-pools
  python3 scripts/checks/repo_checks.py deployment-http-clients --self-test
  python3 scripts/checks/repo_checks.py deployment-http-clients
  python3 scripts/checks/repo_checks.py forgejo-list-paging --self-test
  python3 scripts/checks/repo_checks.py forgejo-list-paging
  python3 scripts/checks/repo_checks.py error-first-word --self-test
  python3 scripts/checks/repo_checks.py error-first-word
  python3 scripts/checks/repo_checks.py trace-context-callers --self-test
  python3 scripts/checks/repo_checks.py trace-context-callers
  python3 scripts/checks/repo_checks.py identity-file-exclusions --self-test
  python3 scripts/checks/repo_checks.py identity-file-exclusions
  python3 scripts/checks/repo_checks.py aws-eks-cfn --self-test
  python3 scripts/checks/repo_checks.py aws-eks-cfn
  python3 scripts/checks/repo_checks.py mcp-settings --self-test
  python3 scripts/checks/repo_checks.py rust-validation-source
  python3 scripts/checks/repo_checks.py retired-reference-source
  python3 scripts/checks/repo_checks.py public-address-literals --self-test
  python3 scripts/checks/repo_checks.py private-host-literals --self-test
  python3 scripts/checks/repo_checks.py go-source-classification
  python3 scripts/checks/repo_checks.py ses-email-isolation
  python3 scripts/checks/repo_checks.py turnstile-access-projection --self-test
  python3 scripts/checks/repo_checks.py hosted-overlay-contract --self-test
  python3 scripts/checks/repo_checks.py kind-overlay-peers --self-test
  python3 scripts/checks/repo_checks.py merge-queue-boundary --self-test
  python3 scripts/checks/repo_checks.py merge-queue-boundary
  python3 scripts/checks/repo_checks.py migration-integrity --self-test
  python3 scripts/checks/repo_checks.py migration-integrity
  python3 scripts/checks/repo_checks.py public-api-semantics --self-test
  python3 scripts/checks/repo_checks.py public-api-semantics
  python3 scripts/checks/repo_checks.py dashboard-security --self-test
  python3 scripts/checks/repo_checks.py dashboard-security
  python3 scripts/checks/repo_checks.py design-dom-sinks --self-test
  python3 scripts/checks/repo_checks.py design-dom-sinks
  python3 scripts/checks/repo_checks.py fixture-sidebar-sync --self-test
  python3 scripts/checks/repo_checks.py fixture-sidebar-sync
  python3 scripts/checks/repo_checks.py metal-worker-split-pod --self-test
  python3 scripts/checks/repo_checks.py metal-worker-split-pod
  python3 -I -B scripts/ci/tests/test-metal-worker-split-pod.py
STEPS
  )
}

# The self-tests of the CI, developer and workflow scripts. They run when those
# scripts change: the selector's ci_script_tests (#3119 A6).
run_ci_script_tests() {
  (
  isolate_kind_fixture_environment
  # Git 2.54 starts a detached `git maintenance run --auto` after each commit,
  # which can write into a fixture repository while its test deletes it
  # ("Directory not empty: 'objects'"). Environment config reaches every test's
  # git, including those that set GIT_CONFIG_NOSYSTEM and GIT_CONFIG_GLOBAL.
  local count="${GIT_CONFIG_COUNT:-0}"
  export "GIT_CONFIG_KEY_$count=maintenance.auto" "GIT_CONFIG_VALUE_$count=false"
  export "GIT_CONFIG_KEY_$((count + 1))=gc.auto" "GIT_CONFIG_VALUE_$((count + 1))=0"
  export GIT_CONFIG_COUNT=$((count + 2))
  # test-select-verification.sh runs ~780 checks and otherwise tails Policy by
  # 2-4 min at run_side_by_side's nested share/4 worker cap while Policy's
  # 2x-share CPU pin sits mostly idle (infra#1534). Honor an explicit
  # VERIFICATION_TEST_JOBS (e.g. preflight's 1); otherwise size from the
  # runner's CPU share (6 on an 8-share/16-CPU guest, 8 on 16-share/32-CPU).
  unset SELECT_VERIFICATION_DEFERRED_JOBS
  if [ -z "${VERIFICATION_TEST_JOBS:-}" ]; then
    local share="${CODEWIRE_CI_CPU_SHARE:-}" selector_jobs
    if [[ "$share" =~ ^[1-9][0-9]{0,3}$ ]]; then
      selector_jobs=$(( (share * 3 + 3) / 4 ))
      [ "$selector_jobs" -ge 4 ] || selector_jobs=4
      [ "$selector_jobs" -le 8 ] || selector_jobs=8
      export SELECT_VERIFICATION_DEFERRED_JOBS="$selector_jobs"
    fi
  fi
  # The slowest tests come first, so the runner's bound never queues them
  # behind the quick ones (longest-processing-time-first, infra#1534).
  run_side_by_side <<'STEPS'
  scripts/ci/tests/test-select-verification.sh
  scripts/ci/tests/test-workspace-image-verify-workflow.sh
  python3 -I -B scripts/ci/tests/test-cw-runtime-source.py
  scripts/ci/tests/test-orchestrator-scripts.sh
  scripts/ci/tests/test-merge-pr.sh
  scripts/ci/tests/test-build-local-image.sh
  scripts/ci/tests/test-build-once.sh
  scripts/ci/tests/test-integration-postgres.sh
  python3 -I -B scripts/ci/tests/test-cw-image-consumer.py
  scripts/ci/tests/test-workspace-agent-contract.sh
  python3 -I -B scripts/ci/tests/test-ci-workflow-structure.py
  scripts/ci/tests/test-cargo-target-runner-failures.sh
  scripts/ci/tests/test-warm-rust-cache.sh
  scripts/ci/tests/test-free-block-probe.sh
  python3 scripts/dev/test-macos-local-runtime.py
  python3 scripts/dev/test-macos-ext4-tool.py
  python3 scripts/dev/test-macos-cli.py
  python3 -I -B scripts/ci/tests/test-scan-credential-canaries.py
  python3 -I -B scripts/ci/tests/test-scan-token-shapes.py
  python3 -I -B scripts/ci/tests/test-ci-done-measures.py
  python3 -I -B scripts/ci/tests/test-coverage.py
  scripts/ci/tests/test-verify-tested-tree-receipt.sh
  scripts/ci/tests/test-ci-tests-wired.sh
  scripts/ci/tests/test-resolve-deployed-source.sh
  scripts/ci/tests/test-integration-plugins.sh
  scripts/ci/tests/test-rust-toolchain.sh
  scripts/ci/tests/test-policy-drift.sh
  scripts/ci/tests/test-kind-device-ownership.sh
  scripts/ci/tests/test-source-approval-workflow.sh
  scripts/ci/tests/test-kind-runtime-images.sh
  scripts/ci/tests/test-kind-stripe-test-keys.sh
  scripts/ci/tests/test-fetch-openbao-sccache-r2-credentials.sh
  scripts/ci/tests/test-kind-watch-github-app.sh
  scripts/ci/tests/test-select-protected-rust-cache.sh
  scripts/ci/tests/test-fetch-openbao-sccache-r2-protected-credentials.sh
  scripts/ci/tests/test-check-workspace-hack.sh
  scripts/ci/tests/test-select-untrusted-rust-cache.sh
  scripts/ci/tests/test-package-sdk-rust.sh
  python3 -I -B scripts/ci/tests/test-proto-breaking-base.py ResolverTests
  python3 -I -B scripts/ci/tests/test-pod-runtime-context.py
  python3 -I -B scripts/ci/tests/test-workspace-disk-inputs.py
  python3 -I -B scripts/ci/tests/test-workspace-disk-source.py
  python3 -I scripts/ci/images/workspace-disk-source.py check
  scripts/ci/tests/test-local-rust-cache.sh
  scripts/ci/tests/test-darwin-cross-check.sh
  scripts/ci/tests/test-transport-local-vmm-checks.sh
  scripts/ci/tests/test-dev-deployment-smoke-receipt.sh
  scripts/ci/tests/test-run-side-by-side.sh
  scripts/ci/tests/test-policy-cpu-cap.sh
  scripts/ci/tests/test-heavy-unit-rustc.sh
  scripts/ci/tests/test-standard-families.sh
  scripts/ci/tests/test-install-cargo-nextest.sh
  scripts/ci/tests/test-load-fixture-images.sh
  scripts/ci/tests/test-build-runner-measure.sh
  scripts/ci/tests/test-bound-cargo-jobs.sh
  scripts/ci/tests/test-run-rust-checks.sh
  python3 -I -B scripts/ci/tests/test-check-orchestration-stack-frames.py
  scripts/ci/tests/test-fetch-test-archive-extract.sh
  scripts/ci/tests/test-place-build-source.sh
  python3 -B scripts/ci/tests/test-last-scheduled-run.py
  python3 -I -B scripts/ci/tests/test-local-smoke-isolation.py
  python3 -I -B scripts/ci/tests/test-fetch-main-build.py
  scripts/ci/tests/test-pinned-tool.sh
  python3 -I -B scripts/ci/tests/test-cargo-timings-summary.py
  scripts/ci/tests/test-fetch-pinned-gh.sh
  python3 -I -B scripts/ci/tests/test-check-github-app-permissions.py
  python3 -I -B scripts/ci/tests/test-render-terminal-svg.py
  python3 -I -B scripts/ci/tests/test-ci-job-plan.py
  scripts/ci/tests/test-service-ssh-image-verifier.sh
  scripts/ci/tests/test-shellcheck-policy-domain.sh
  scripts/ci/tests/test-require-verification-results.sh
  scripts/ci/tests/test-resolve-cargo-target-dir.sh
  scripts/ci/tests/test-runner-no-bytecode.sh
  scripts/ci/tests/test-package-codewire-desktop.sh
  scripts/ci/tests/test-cargo-cache-capacity.sh
  scripts/ci/tests/test-ci-tool-downloads.sh
  python3 -B scripts/ci/tests/test-linux-vmm-kernel.py
  scripts/ci/tests/test-dashboard-image-network-probe.sh
  scripts/ci/tests/test-build-dashboard-image.sh
  python3 -I -B scripts/ci/tests/test-cw-image-context.py
  python3 -I -B scripts/ci/tests/test-cw-image-source.py
  scripts/ci/tests/test-build-kind-smokes.sh
  python3 -B scripts/ci/tests/test-kind-build-artifacts.py
  scripts/ci/tests/test-preflight-openbao-native-secrets.sh
  scripts/ci/tests/test-sync-local-secrets.sh
  scripts/ci/tests/test-run-host-rust-build.sh
  scripts/ci/tests/test-selfhost-vm.sh
  python3 -B scripts/ci/tests/test-integration-lane.py
  python3 scripts/dev/test-macos-git-tool.py
  python3 scripts/dev/test-linux-local-runtime.py
  python3 scripts/dev/test-queue-pr-packages.py
  python3 scripts/dev/test-preflight-release-receipts.py
STEPS
  )
}

# The parts of the policy family for this selection, one per line, in order.
# Local merge qualification runs them as parallel lanes; nothing else decides
# what policy consists of.
policy_parts() {
  # A legacy trusted selector does not know when omission is authoritative, so
  # it must retain the historical full ShellCheck behavior. Only a trusted
  # selector that emits policy_shell_omittable may omit the shell domain. The
  # CI-script tests follow the same rule with ci_script_tests_omittable.
  if selected policy_shell || ! selected policy_shell_omittable; then
    printf 'policy-shell\n'
  fi
  printf 'policy-repo-rules\n'
  if selected ci_script_tests || ! selected ci_script_tests_omittable; then
    printf 'policy-ci-script-tests\n'
  fi
  # The artifact planner's suite runs when one of its inputs changes (#3119
  # L3). A selection without ci_plan_tests_omittable runs it with Deploy, as
  # before.
  if selected ci_plan_tests; then
    printf 'policy-planner-tests\n'
  fi
}

run_policy_part() {
  case "$1" in
    policy-shell) run_shell_policy ;;
    policy-repo-rules) run_repo_rules ;;
    policy-ci-script-tests) run_ci_script_tests ;;
    policy-planner-tests) scripts/ci/plan/test.sh ;;
    *) return 2 ;;
  esac
}

# The Tooling job's families for this selection, one per line, under the
# conditions its separate workflow steps had: ShellCheck as Policy decides it
# (policy_parts), each other family on its own token.
tooling_parts() {
  local entry
  if selected policy_shell || { selected policy && ! selected policy_shell_omittable; }; then
    printf 'policy-shell\n'
  fi
  for entry in \
      confidential-script-tests:confidential_script_tests \
      dev-smoke-script-tests:dev_smoke_script_tests \
      release:release \
      deploy:deploy \
      workspace-agents:workspace_agents \
      security:security \
      edge:edge_kind; do
    if selected "${entry#*:}"; then
      printf '%s\n' "${entry%%:*}"
    fi
  done
}

# One Tooling family in its own runner process, with the environment its own
# workflow step gave it: only Security, Edge and Deploy read the trusted
# selection, and only ShellCheck reads the pull request's base. Deploy reads it
# for one decision: whether Policy owns the planner's suite
# (ci_plan_tests_omittable), so the suite runs once, not in both jobs.
run_tooling_family() {
  local -a environment=(env -u VERIFICATION_SELECTION -u CODEWIRE_SHELL_POLICY_BASE
    "VERIFICATION_TEST_JOBS=${TOOLING_FAMILY_JOBS:?}")
  case "$1" in
    security|edge|deploy) environment+=("VERIFICATION_SELECTION=$SELECTION") ;;
    policy-shell) environment+=("CODEWIRE_SHELL_POLICY_BASE=${CODEWIRE_SHELL_POLICY_BASE:-}") ;;
  esac
  "${environment[@]}" "$ROOT/scripts/ci/verify/run-product-verification.sh" "$1"
}

# The Tooling job runs its selected families side by side, so its wall time
# is near its slowest family's rather than their sum (infra#1534), and the
# first failure stops the rest (#3013). Its guest has a share of the host's
# CPUs and a fixed memory (a medium guest: 8 CPUs, 6 GiB), and every family
# runs its own tests side by side, so the families are bounded too: on main
# run 22789, seven families each starting every test at once timed out a
# deadline-bound Dev smoke test.
# - ShellCheck runs first, alone: a full analysis holds 4.4-4.8 GB.
# - The others run at most half the share at once (at most three), longest
#   first, and each runs half the share of its own tests at once.
# VERIFICATION_TEST_JOBS, when the caller sets it, bounds both instead.
run_tooling() {
  local parts share family_limit ordered family
  parts="$(tooling_parts)"
  if [ -z "$parts" ]; then
    echo 'Tooling: no family is selected'
    return 0
  fi
  printf 'Tooling families: %s\n' "$(tr '\n' ' ' <<<"$parts")"
  # The CPU share as cpu-share.sh reads it, else this host's CPUs.
  share="${CODEWIRE_CI_CPU_SHARE:-}"
  [[ "$share" =~ ^[1-9][0-9]{0,3}$ ]] || share="$(nproc)"
  family_limit=$((share / 2))
  [ "$family_limit" -ge 1 ] || family_limit=1
  [ "$family_limit" -le 3 ] || family_limit=3
  family_limit="${VERIFICATION_TEST_JOBS:-$family_limit}"
  TOOLING_FAMILY_JOBS="${VERIFICATION_TEST_JOBS:-$(( share / 2 > 0 ? share / 2 : 1 ))}"
  if grep -qx policy-shell <<<"$parts"; then
    run_side_by_side <<<'run_tooling_family policy-shell' || return
  fi
  ordered=''
  # Longest-first so the 3-family Tooling window starts dev-smoke-script-tests
  # (~200 s on main) immediately instead of queuing it behind four shorter
  # families (infra#1534).
  for family in dev-smoke-script-tests edge deploy release security workspace-agents \
      confidential-script-tests; do
    if grep -qx "$family" <<<"$parts"; then
      ordered+="run_tooling_family $family"$'\n'
    fi
  done
  [ -n "$ordered" ] || return 0
  VERIFICATION_TEST_JOBS="$family_limit" run_side_by_side <<<"${ordered%$'\n'}"
}

run_policy() {
  local part
  for part in $(policy_parts); do
    run_policy_part "$part"
  done
}

# buf, from its pinned release binary: building it with go install took 47 s
# of every Contracts run (main run 23329). The SHA-256 is the one the release
# publishes in its sha256.txt. The Makefile's proto-tools target installs the
# same version (test-select-verification.sh keeps the two equal).
readonly BUF_VERSION='1.50.0'
readonly BUF_URL="https://github.com/bufbuild/buf/releases/download/v${BUF_VERSION}/buf-Linux-x86_64"
readonly BUF_SHA256='154ea883ce098eac4fa106ff9ee4e4964bb97f809dd8ec9c34a432b466ce1494'
readonly PROTOC_SHA256='6930ebf62bd4ea607b98fff052596c6ee564b9835b4ce172c75a3f53ae9d91b7'
readonly PROTOC_PYTHON_VERSION='30.2'
readonly PROTOC_PYTHON_SHA256='327e9397c6fb3ea2a542513a3221334c6f76f7aa524a7d2561142b67b312a01f'
readonly PROTOC_GEN_GO_VERSION='v1.36.5'
readonly PROTOC_GEN_CONNECT_GO_VERSION='v1.18.1'

install_contract_toolchain() {
  [ "$(uname -s)/$(uname -m)" = Linux/x86_64 ] || {
    echo '::error::the pinned buf is the x86_64 Linux build' >&2
    return 1
  }
  local cache="${CODEWIRE_TOOL_CACHE:-}"
  mkdir -p "$HOME/.proto-tools/bin"
  [ -z "$cache" ] || mkdir -p "$cache"

  local cached_buf="${cache:+$cache/buf-$BUF_SHA256}"
  if [ -n "$cached_buf" ] && [ -f "$cached_buf" ] \
      && [ "$(sha256sum "$cached_buf" | cut -d' ' -f1)" = "$BUF_SHA256" ]; then
    install -m 0755 "$cached_buf" "$HOME/.proto-tools/bin/buf"
  else
    "$ROOT/scripts/ci/release/fetch-pinned.sh" "$BUF_URL" "$BUF_SHA256" "$HOME/.proto-tools/bin/buf.partial"
    chmod 0755 "$HOME/.proto-tools/bin/buf.partial"
    mv -f -- "$HOME/.proto-tools/bin/buf.partial" "$HOME/.proto-tools/bin/buf"
    if [ -n "$cached_buf" ]; then
      cp -f -- "$HOME/.proto-tools/bin/buf" "$cached_buf.partial.$$"
      mv -f -- "$cached_buf.partial.$$" "$cached_buf"
    fi
  fi
  [ "$("$HOME/.proto-tools/bin/buf" --version)" = "$BUF_VERSION" ] || {
    echo "::error::the installed buf is not $BUF_VERSION" >&2
    return 1
  }

  # The two plugins publish no checksummed Linux binary (connect-go none at
  # all); go install checks their module sums against the checksum database.
  # Keep the built plugins under CODEWIRE_TOOL_CACHE keyed by Go version and
  # module pins so warm seats skip re-downloading and rebuilding them.
  local go_ver plugin_key cached_plugins
  go_ver="$(go version | awk '{print $3}')"
  plugin_key="go-proto-plugins-${go_ver}-${PROTOC_GEN_GO_VERSION}-${PROTOC_GEN_CONNECT_GO_VERSION}"
  cached_plugins="${cache:+$cache/$plugin_key}"
  if [ -n "$cached_plugins" ] && [ -f "$cached_plugins/.ready" ] \
      && [ -x "$cached_plugins/protoc-gen-go" ] \
      && [ -x "$cached_plugins/protoc-gen-connect-go" ]; then
    install -m 0755 "$cached_plugins/protoc-gen-go" "$HOME/.proto-tools/bin/protoc-gen-go"
    install -m 0755 "$cached_plugins/protoc-gen-connect-go" "$HOME/.proto-tools/bin/protoc-gen-connect-go"
  else
    GOBIN="$HOME/.proto-tools/bin" go install "google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOC_GEN_GO_VERSION}"
    GOBIN="$HOME/.proto-tools/bin" go install "connectrpc.com/connect/cmd/protoc-gen-connect-go@${PROTOC_GEN_CONNECT_GO_VERSION}"
    if [ -n "$cached_plugins" ]; then
      rm -rf -- "$cached_plugins"
      mkdir -p "$cached_plugins"
      install -m 0755 "$HOME/.proto-tools/bin/protoc-gen-go" "$cached_plugins/protoc-gen-go"
      install -m 0755 "$HOME/.proto-tools/bin/protoc-gen-connect-go" "$cached_plugins/protoc-gen-connect-go"
      printf '%s\n' "$plugin_key" > "$cached_plugins/.ready"
    fi
  fi

  local cached_protoc="${cache:+$cache/protoc-$PROTOC_SHA256.zip}" protoc_zip=/tmp/protoc.zip
  if [ -n "$cached_protoc" ] && [ -f "$cached_protoc" ] \
      && [ "$(sha256sum "$cached_protoc" | cut -d' ' -f1)" = "$PROTOC_SHA256" ]; then
    protoc_zip="$cached_protoc"
  else
    scripts/ci/release/fetch-pinned.sh "https://github.com/protocolbuffers/protobuf/releases/download/v35.1/protoc-35.1-linux-x86_64.zip" \
      6930ebf62bd4ea607b98fff052596c6ee564b9835b4ce172c75a3f53ae9d91b7 /tmp/protoc.zip
    if [ -n "$cached_protoc" ]; then
      cp -f -- /tmp/protoc.zip "$cached_protoc.partial.$$"
      mv -f -- "$cached_protoc.partial.$$" "$cached_protoc"
    fi
  fi
  rm -rf "$HOME/.proto-tools/protoc"
  mkdir -p "$HOME/.proto-tools/protoc"
  unzip -o -q "$protoc_zip" -d "$HOME/.proto-tools/protoc"

  local cached_protoc_py="${cache:+$cache/protoc-$PROTOC_PYTHON_SHA256.zip}" protoc_py_zip=/tmp/protoc-python.zip
  if [ -n "$cached_protoc_py" ] && [ -f "$cached_protoc_py" ] \
      && [ "$(sha256sum "$cached_protoc_py" | cut -d' ' -f1)" = "$PROTOC_PYTHON_SHA256" ]; then
    protoc_py_zip="$cached_protoc_py"
  else
    scripts/ci/release/fetch-pinned.sh "https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_PYTHON_VERSION}/protoc-${PROTOC_PYTHON_VERSION}-linux-x86_64.zip" \
      "$PROTOC_PYTHON_SHA256" /tmp/protoc-python.zip
    if [ -n "$cached_protoc_py" ]; then
      cp -f -- /tmp/protoc-python.zip "$cached_protoc_py.partial.$$"
      mv -f -- "$cached_protoc_py.partial.$$" "$cached_protoc_py"
    fi
  fi
  rm -rf "$HOME/.proto-tools/protoc-python"
  mkdir -p "$HOME/.proto-tools/protoc-python"
  unzip -o -q "$protoc_py_zip" -d "$HOME/.proto-tools/protoc-python"

  local go_bin
  go_bin="$(go env GOPATH)/bin"
  export PATH="$HOME/.proto-tools/protoc/bin:$HOME/.proto-tools/bin:$go_bin:$PATH"

  if [ -n "$cache" ]; then
    local py_key cached_venv
    py_key="$( (python3 --version; sha256sum proto/python-tools.lock) | sha256sum | cut -c1-24 )"
    cached_venv="$cache/venv-proto-$py_key"
    if [ ! -f "$cached_venv/.ready" ] || [ ! -x "$cached_venv/bin/protoc-gen-connectrpc" ]; then
      rm -rf -- "$cached_venv"
      python3 -m venv "$cached_venv"
      "$cached_venv/bin/python" -m pip install --quiet --require-hashes \
        -r proto/python-tools.lock
      printf '%s\n' "$py_key" > "$cached_venv/.ready"
    fi
    rm -rf -- .venv-proto
    ln -s "$cached_venv" .venv-proto
  else
    python3 -m venv .venv-proto
    .venv-proto/bin/python -m pip install --quiet --require-hashes \
      -r proto/python-tools.lock
  fi
}

run_contracts_proto() {
  local base_sha="${VERIFICATION_PR_BASE_SHA:-${VERIFICATION_PUSH_BEFORE_SHA:-}}"
  local -a proto_packages=() package
  local admin_in_proto_packages=false
  for package in codewire-proto codewire-admin-proto; do
    if rust_packages_shard_covers "$package"; then
      echo "Contracts: $package's tests run in the Rust / transport packages shard of this run"
    else
      proto_packages+=(-p "$package")
      [ "$package" != codewire-admin-proto ] || admin_in_proto_packages=true
    fi
  done

  # Pre-compile the Rust proto test binaries in the background while buf, Go,
  # TypeScript and Python contract checks run (~90-120 s). Cargo reads only
  # proto/, Cargo.* and crates/, never the generated Go/TS/Python trees (#7909).
  # Keep the pid and log path non-local so the RETURN trap still sees them
  # under `set -u` after the function's local scope unwinds.
  _contracts_prebuild_log="$(mktemp "${TMPDIR:-/tmp}/codewire-contracts-rust-prebuild.XXXXXX")"
  _contracts_prebuild_pid=''
  (
    if [ "$admin_in_proto_packages" = true ]; then
      CARGO_PROFILE_DEV_DEBUG=0 cargo test --locked --no-run "${proto_packages[@]}"
    else
      if [ "${#proto_packages[@]}" -gt 0 ]; then
        CARGO_PROFILE_DEV_DEBUG=0 cargo test --locked --no-run "${proto_packages[@]}"
      fi
      CARGO_PROFILE_DEV_DEBUG=0 cargo test --locked --no-run -p codewire-admin-proto --test descriptor_parity
    fi
  ) >"$_contracts_prebuild_log" 2>&1 &
  _contracts_prebuild_pid=$!

  cleanup_contracts_prebuild() {
    trap - RETURN
    if [ -n "${_contracts_prebuild_pid:-}" ] && kill -0 "$_contracts_prebuild_pid" 2>/dev/null; then
      kill "$_contracts_prebuild_pid" 2>/dev/null || true
      wait "$_contracts_prebuild_pid" 2>/dev/null || true
    fi
    if [ -n "${_contracts_prebuild_log:-}" ]; then
      rm -f -- "$_contracts_prebuild_log"
    fi
    unset _contracts_prebuild_pid _contracts_prebuild_log
  }
  trap cleanup_contracts_prebuild RETURN

  install_contract_toolchain
  if [ -z "$base_sha" ] || [[ "$base_sha" =~ ^0+$ ]]; then
    base_sha="$(git rev-parse HEAD^)"
  fi
  (
    cd proto
    buf lint
  )
  python3 scripts/checks/proto_breaking.py --self-test
  BUF="$(command -v buf)" python3 scripts/ci/tests/test-proto-breaking-base.py BufPreimageTests
  # A pull request is compared with where it left main, not main's tip (#4178).
  local merge_base=()
  [ -z "${VERIFICATION_PR_BASE_SHA:-}" ] || merge_base=(--merge-base)
  BUF="$(command -v buf)" python3 scripts/checks/proto_breaking.py --base-sha "$base_sha" \
    ${merge_base[@]+"${merge_base[@]}"}
  (
    cd proto
    rm -rf \
      ../libs/gen-go/codewire \
      ../libs/gen-python/codewire \
      ../packages/codewire-proto-ts/src/gen/codewire
    PATH="$HOME/.proto-tools/protoc-python/bin:$PATH" buf generate --template buf.gen.codewire.yaml
    buf generate --template buf.gen.google-rpc-ts.yaml
    PATH="$HOME/.proto-tools/protoc-python/bin:$PATH" buf generate --template buf.gen.google-rpc-python.yaml
  )
  git diff --exit-code \
    libs/gen-go libs/gen-python packages/codewire-proto-ts/src/gen
  local generated_untracked
  generated_untracked="$(git ls-files --others --exclude-standard -- \
    libs/gen-go libs/gen-python packages/codewire-proto-ts/src/gen)"
  if [ -n "$generated_untracked" ]; then
    printf '%s\n' "$generated_untracked" >&2
    echo 'generated proto code is untracked; run generation and commit it' >&2
    return 1
  fi

  # Run independent Go, TypeScript, boundary-policy and Python checks in parallel.
  local -a check_pids=()
  local check_failed=0
  (cd libs/gen-go && GOWORK=off go build ./... && GOWORK=off go vet ./...) &
  check_pids+=("$!")
  (bun --filter @codewire/proto-ts typecheck) &
  check_pids+=("$!")
  (python3 scripts/checks/repo_checks.py proto-package-boundaries --self-test) &
  check_pids+=("$!")
  (python3 -B scripts/runtime/tests/verify-smoke-rpc-proto.py) &
  check_pids+=("$!")
  (PYTHONPATH=libs/gen-python .venv-proto/bin/python - <<'PY'
import py_compile
from pathlib import Path

root = Path("libs/gen-python")
modules = [
    ".".join(path.relative_to(root).with_suffix("").parts)
    for path in sorted(root.rglob("*.py"))
    if path.name.endswith("_pb2.py")
]
for module in modules:
    __import__(module)
stubs = sorted(root.rglob("*_connect.py"))
for stub in stubs:
    py_compile.compile(str(stub), doraise=True)
print(f"generated Python message imports: {len(modules)}; Connect stubs compiled: {len(stubs)}")
PY
  ) &
  check_pids+=("$!")
  local pid
  for pid in "${check_pids[@]}"; do
    wait "$pid" || check_failed=1
  done
  [ "$check_failed" -eq 0 ] || return 1

  # Wait for the overlapped Rust proto pre-compile and surface its full output.
  local rust_prebuild_status=0
  wait "$_contracts_prebuild_pid" || rust_prebuild_status=$?
  _contracts_prebuild_pid=''
  cat "$_contracts_prebuild_log"
  [ "$rust_prebuild_status" -eq 0 ] || return "$rust_prebuild_status"

  # The Rust descriptor sets are compiled from proto/ by the proto crates'
  # build scripts, not by buf (#4950). This holds them to the pinned buf's:
  # equal as messages, and generating the same Rust.
  local buf_descriptor_set proto_test_status=0
  buf_descriptor_set="$(mktemp "${TMPDIR:-/tmp}/codewire-buf-descriptor-set.XXXXXX")"
  (cd proto && buf build --as-file-descriptor-set -o "$buf_descriptor_set")
  if [ "$admin_in_proto_packages" = true ]; then
    # Run the proto unit tests and ignored descriptor_parity tests in one Cargo
    # invocation so Cargo's feature unification compiles codewire-proto and
    # codewire-admin-proto once instead of rebuilding both crates (~120 s on CI).
    CODEWIRE_BUF_DESCRIPTOR_SET="$buf_descriptor_set" \
      CARGO_PROFILE_DEV_DEBUG=0 \
      cargo test --locked "${proto_packages[@]}" -- --include-ignored || proto_test_status=$?
  else
    if [ "${#proto_packages[@]}" -gt 0 ]; then
      CARGO_PROFILE_DEV_DEBUG=0 cargo test --locked "${proto_packages[@]}" || proto_test_status=$?
    fi
    if [ "$proto_test_status" -eq 0 ]; then
      CODEWIRE_BUF_DESCRIPTOR_SET="$buf_descriptor_set" \
        CARGO_PROFILE_DEV_DEBUG=0 \
        cargo test --locked -p codewire-admin-proto --test descriptor_parity -- --ignored \
        || proto_test_status=$?
    fi
  fi
  rm -f "$buf_descriptor_set"
  [ "$proto_test_status" -eq 0 ] || return "$proto_test_status"
}

run_contracts() {
  if ! selected contracts_proto; then
    echo "::error::Contracts selected without contracts_proto"
    exit 1
  fi

  install_bun_dependencies
  run_contracts_proto
}

run_go_support() {
  if selected go_tailnet; then
    scripts/ci/verify/tailnet-parity.sh
  fi
  if selected go_consumer_interop; then
    CARGO_PROFILE_DEV_DEBUG=0 \
      cargo test --locked -p codewire-server-core \
      --test go_consumer_interop generated_go_client_consumes_rust_connect \
      -- --exact --ignored --nocapture
  fi
}

run_web() {
  install_bun_dependencies
  if rust_packages_shard_covers codewire-dashboard-web; then
    echo "Web: codewire-dashboard-web's tests run in the Rust / transport packages shard of this run"
  else
    CARGO_PROFILE_DEV_DEBUG=0 \
      cargo test --locked -p codewire-dashboard-web --lib
  fi
  bun run --cwd apps/dashboard typecheck
  bun run --cwd apps/dashboard test:fixtures
  ./apps/dashboard/node_modules/.bin/playwright test \
    --config apps/dashboard/playwright.config.ts --list
  scripts/ci/tests/test-dashboard-browser-gate.sh
  scripts/ci/tests/test-run-design-fixtures.sh
  if [ "${CODEWIRE_SKIP_DESIGN_FIXTURES:-0}" = 1 ]; then
    echo 'Web: design-fixture browser tests run in the dedicated Design fixtures verification shards of this run'
  else
    scripts/ci/verify/run-design-fixtures.sh
  fi
  scripts/checks/security/audit-js-supply-chain.sh
  scripts/checks/security/audit-runtime-images.sh --self-test
  scripts/checks/security/audit-runtime-images.sh
  if selected kind; then
    echo 'dashboard image verification deferred to the exact-image Kind transaction'
  elif [ "${CODEWIRE_DASHBOARD_IMAGE_DEFERRED:-false}" = true ]; then
    echo 'dashboard image verification left to Dev delivery, which builds the exact image'
  else
    run_dashboard_image
  fi
}

# The Zola docs site, built and checked (internal links, deterministic output,
# routes and page contracts) by the dashboard image's own docs stage with its
# checksum-pinned Zola. Nothing is exported; the image build is web's. The
# image has no Git history, so a pull request's page dates are checked here,
# against the pages it changes.
run_docs() {
  docker buildx build --file apps/dashboard/Dockerfile --target docs-builder \
    --output type=cacheonly .
  if [ -n "${VERIFICATION_PR_BASE_SHA:-}" ]; then
    python3 apps/docs/zola/tests/verify_site.py --site-root apps/docs/zola \
      --dates-since "$VERIFICATION_PR_BASE_SHA"
  fi
}

run_dashboard_image() {
  make verify-dashboard-image \
    DASHBOARD_VERIFY_IMAGE="codewire-dashboard:verification-${GITHUB_RUN_ID:-local}"
}

run_ios_config() {
  python3 - <<'PY'
from pathlib import Path
import plistlib

root = Path("apps/ios")
if "infoPath: Resources/Info.plist" not in (root / "xtool.yml").read_text():
    raise SystemExit("xtool must use the source-owned Info.plist")
with (root / "Resources/Info.plist").open("rb") as stream:
    info = plistlib.load(stream)
schemes = [
    scheme
    for entry in info.get("CFBundleURLTypes", [])
    for scheme in entry.get("CFBundleURLSchemes", [])
]
if schemes != ["sh.codewire.ios"]:
    raise SystemExit("Info.plist must register exactly the iOS OAuth callback scheme")
PY
}

run_ios() {
  run_ios_config
  make ios-test
}

# The iOS package's Swift tests in the pinned Swift image (Standard's ios
# family; make ios-test is the local equivalent).
run_ios_swift_package() {
  run_ios_config
  docker build --file - apps/ios <<'DOCKERFILE'
FROM swift@sha256:0ff707a48519cf1473616c759e019bcff21cfbafa3d2687bf8fd41a2757adc9a
WORKDIR /workspace
COPY . .
RUN swift test --scratch-path /tmp/codewire-ios-build
DOCKERFILE
}

# Standard verification's selected families (infra#1534): Web side by side
# with the others in order, so the job takes the longer of the two (main run
# 23329: 626 s with every family one after another). The first failure stops
# the rest (#3013). Each family keeps the selection condition its own step
# had. Contracts is not one of them: it runs in its own job beside Standard
# (run-product-verification.sh contracts), in its own checkout, and fails when
# the generated code it regenerates differs from the checked-in code these
# families read (main run 23934: Contracts ran alone first for about 175 s).
standard_families() {
  local family token
  for family in sdk-go:sdk_go sdk-ts:sdk_ts \
      sdk-python:sdk_python ios:ios; do
    token="${family#*:}"
    if selected "$token"; then printf '%s\n' "${family%%:*}"; fi
  done
}

run_standard_family() {
  case "$1" in
    go-support) run_go_support ;;
    web) CODEWIRE_DASHBOARD_IMAGE_DEFERRED=true run_web ;;
    docs) run_docs ;;
    sdk-go) run_sdk_go ;;
    sdk-ts) run_sdk_ts ;;
    sdk-python) run_sdk_python ;;
    ios) run_ios_swift_package ;;
    *) echo "::error::unknown Standard family: $1" >&2; return 2 ;;
  esac
}

run_standard_in_order() {
  local family started
  for family in "$@"; do
    echo "[standard] $family: start"
    started=$SECONDS
    # Not a condition: a family called on the left of || runs without
    # errexit, so a failed command inside it, such as three failed design
    # fixtures before passing audits, left the family green (run 44624).
    run_standard_family "$family"
    # Each family's own time: a lane's log is printed whole at its end, so
    # without it only the lane's total shows (infra#1534, step D1).
    echo "[standard] $family: finish (elapsed_seconds=$((SECONDS - started)))"
  done
}

run_standard() {
  local -a others=() lanes=()
  mapfile -t others < <(standard_families)
  if selected web; then lanes+=('run_standard_in_order web'); fi
  # Docs (~226 s) and go-support (~143-262 s) each run in their own lane beside
  # Web and the SDK lane (sdk-go/sdk-ts/sdk-python, ~81-211 s), so Standard's
  # wall time stays near the longest single lane instead of serializing the SDKs
  # behind go-support (infra#1534).
  if selected docs; then lanes+=('run_standard_in_order docs'); fi
  if selected go_support; then lanes+=('run_standard_in_order go-support'); fi
  if [ "${#others[@]}" -gt 0 ]; then lanes+=("run_standard_in_order ${others[*]}"); fi
  if [ "${#lanes[@]}" -eq 0 ]; then
    echo 'Standard: no family is selected (Contracts runs in its own job)'
    return 0
  fi
  printf 'Standard families side by side: %s\n' "${lanes[*]}"
  VERIFICATION_TEST_JOBS="${#lanes[@]}" run_side_by_side < <(printf '%s\n' "${lanes[@]}")
}

run_sdk_go() {
  (cd libs/sdk-go && GOWORK=off go build ./... && GOWORK=off go vet ./... \
    && GOWORK=off go test ./... -count=1 -timeout 60s)
  make test-sdk-examples-go
}

run_sdk_ts() {
  make test-sdk-ts
  make test-sdk-examples-ts
  local package_work
  package_work="$(mktemp -d "${TMPDIR:-/tmp}/codewire-sdk-ts-package.XXXXXX")"
  scripts/ci/release/package-sdk-ts.sh "$package_work"
  rm -rf -- "$package_work"
  scripts/runtime/tests/test-run-sdk-ts-e2e.sh
}

run_sdk_python() {
  local repository_root="$PWD"
  make test-sdk-examples-python
  local package_work sdist wheel
  package_work="$(mktemp -d "${TMPDIR:-/tmp}/codewire-sdk-python-package.XXXXXX")"
  local -a pip_cache_args=()
  [ -z "${CODEWIRE_TOOL_CACHE:-}" ] || pip_cache_args=(--cache-dir "$CODEWIRE_TOOL_CACHE/pip-cache")
  python3 -m venv .venv-sdk
  .venv-sdk/bin/python -m pip install "${pip_cache_args[@]}" --require-hashes \
    -r libs/sdk-python/requirements-pip.lock
  scripts/ci/release/package-sdk-python.sh "$package_work/dist"
  sdist="$(find "$package_work/dist" -maxdepth 1 -type f -name '*.tar.gz' -print -quit)"
  wheel="$(find "$package_work/dist" -maxdepth 1 -type f -name '*.whl' -print -quit)"
  [ -n "$sdist" ]
  [ -n "$wheel" ]
  .venv-sdk/bin/python -m pip install "${pip_cache_args[@]}" --require-hashes \
    -r libs/sdk-python/requirements.lock
  .venv-sdk/bin/python -m pip install --force-reinstall --no-deps "$wheel"
  local sdk_site_packages forbidden_package
  sdk_site_packages="$(
    .venv-sdk/bin/python -c \
      'import sysconfig; print(sysconfig.get_paths()["purelib"])'
  )"
  [ -d "$sdk_site_packages/codewire/v1" ]
  [ -d "$sdk_site_packages/google/rpc" ]
  for forbidden_package in admin console internal testing; do
    if [ -e "$sdk_site_packages/codewire/$forbidden_package" ]; then
      echo "::error::Python SDK wheel leaked generated codewire/$forbidden_package" >&2
      return 1
    fi
  done
  (cd libs/sdk-python && PYTHONPATH="$repository_root/libs/gen-python${PYTHONPATH:+:$PYTHONPATH}" \
    "$repository_root/.venv-sdk/bin/python" -m unittest test_sdk test_transport test_cw_runtime test_desktop -v)
  (cd /tmp && "$repository_root/.venv-sdk/bin/python" -c \
    'from codewire._transport import ConnectTransport; from codewire.errors import CodewireError; from codewire.v1.api_key_connect import ApiKeyServiceClientSync; from google.rpc.error_details_pb2 import BadRequest; assert CodewireError and BadRequest and isinstance(ConnectTransport("https://codewire.example", "").client(ApiKeyServiceClientSync), ApiKeyServiceClientSync)')
  scripts/runtime/tests/test-run-sdk-python-e2e.sh
  rm -rf -- "$package_work"
}

run_confidential_script_tests() {
  scripts/runtime/tests/test-resolve-coco-support-lock.sh
  scripts/runtime/tests/test-confidential-snp-smoke-contract.sh
  scripts/runtime/tests/test-confidential-binding-proof.sh
  scripts/runtime/tests/test-confidential-storage-proof.sh
}

# The Dev smoke script tests are independent once the dashboard's
# dependencies are installed; run_side_by_side runs them side by side.
run_dev_smoke_script_tests() {
  install_bun_dependencies
  # Longest-first so 50-200 s suites start immediately instead of creating a
  # straggler tail under run_side_by_side (infra#1534).
  run_side_by_side <<'STEPS'
  scripts/runtime/tests/test-smoke-dev.sh
  python3 -B scripts/ci/tests/test-check-metal-worker-warm-pool.py
  python3 -B scripts/runtime/tests/test-hosted-checkout-fixture.py
  scripts/runtime/tests/test-local-platform-sources-smoke.sh
  scripts/runtime/tests/test-vm-death-recovery-proof.sh
  scripts/runtime/tests/test-sandbox-capacity-load.sh
  scripts/runtime/tests/test-private-checkout-smoke.sh
  scripts/runtime/tests/test-smoke-dev-transport-matrix.sh
  scripts/runtime/tests/test-provision-prod-smoke-user.sh
  scripts/runtime/tests/test-provider-github-smoke.sh
  scripts/runtime/tests/test-provider-openai-smoke.sh
  scripts/runtime/tests/test-hosted-interception-walk.sh
  scripts/runtime/tests/test-hosted-interception-sleep-walk.sh
  scripts/runtime/tests/test-secrets-credentials-acceptance-runner.sh
  scripts/runtime/tests/test-provider-anthropic-smoke.sh
  python3 -B scripts/runtime/tests/test-provider-anthropic-workload.py
  python3 -B scripts/runtime/tests/test-provider-github-workload.py
  bun test apps/dashboard/scripts/prepare-dev-smoke-browser-auth.test.ts
  bun test apps/dashboard/scripts/dev-ux-ownership.test.ts
  scripts/runtime/tests/test-provision-dev-smoke-user.sh
  scripts/runtime/tests/test-provision-dev-billing-rehearsal-password.sh
  scripts/runtime/tests/test-smoke-dev-billing-roundtrip.sh
  scripts/runtime/tests/test-provision-dev-invitee-user.sh
  scripts/runtime/tests/test-provision-dev-personal-walk-user.sh
  scripts/runtime/tests/test-personal-credentials-walk.sh
  scripts/runtime/tests/test-hosted-interception-gate.sh
  scripts/runtime/tests/test-provision-dev-scratch-account.sh
  scripts/runtime/tests/test-make-dev-acceptance-unlimited.sh
  scripts/runtime/tests/test-grant-dev-walk-org-credit.sh
  scripts/runtime/tests/test-smoke-prod.sh
  scripts/runtime/tests/test-ensure-continuity-sandbox.sh
  scripts/runtime/tests/test-check-pod-continuity.sh
  scripts/runtime/tests/test-workspace-binding-proof.sh
  scripts/runtime/tests/test-warm-pool-proof.sh
  scripts/runtime/tests/test-kill-test-overhead-matrix.sh
  scripts/runtime/tests/test-kill-test-round.sh
  scripts/runtime/tests/test-dev-initial-private-checkout.sh
  scripts/runtime/tests/test-provider-codex-smoke.sh
  python3 -B scripts/runtime/tests/test-provider-codex-workload.py
  python3 -B scripts/runtime/tests/test-provider-openai-workload.py
  scripts/runtime/tests/test-run-sdk-go-e2e.sh
  scripts/runtime/tests/test-run-sdk-rust-e2e.sh
  python3 -B scripts/runtime/tests/test-native-mesh-listener.py
  python3 -B scripts/runtime/tests/test-reliability-canary.py
  python3 -B scripts/runtime/tests/test-computesdk-rollout-soak.py
  scripts/runtime/tests/test-smoke-dev-combinatorial-matrix.sh
  scripts/runtime/tests/test-smoke-dev-exec-soak.sh
  scripts/runtime/tests/test-smoke-dev-rollout-under-load.sh
  scripts/runtime/tests/test-smoke-metal-v2-release.sh
  scripts/runtime/tests/test-chaos-metal-v2.sh
  scripts/runtime/tests/test-unified-smoke.sh
  scripts/runtime/tests/test-run-prerelease-soak-suite.sh
  python3 -B scripts/runtime/tests/verify-smoke-rpc-proto.py
  python3 -B scripts/runtime/tests/test-verify-smoke-rpc-proto.py
STEPS
}

run_rust() {
  if rust_shard local-vmm && selected rust_pkg_codewire_desktop; then
    run_detached_desktop
  fi
  if rust_shard packages && has_root_rust_selection; then
    run_rust_packages rust_pkg_
  fi
  rust_shard features || return 0
  check_shard_stage || return $?
  local feature_tests_before="${SHARD_TESTS:-0}"
  if [ "$RUST_SHARD_STAGE" = archives ]; then
    SHARD_ARCHIVE_QUEUE=true SHARD_QUEUED_KEYS=() SHARD_QUEUED_BUILDS=()
  elif [ "$RUST_SHARD_STAGE" = checks ] && [ -n "${CARGO_TARGET_DIR:-}" ]; then
    FEATURE_CHECK_QUEUE=true FEATURE_CHECK_NAMES=() FEATURE_CHECK_CMDS=()
  fi
  if shard_stage tests && { selected rust_workspace || selected rust_pkg_codewire_cli || selected rust_pkg_codewire_cli_bin; }; then
    python3 -B scripts/ci/tests/test-cli-host-managed.py || return $?
    python3 -B scripts/ci/tests/test-cli-update-mesh-endpoints.py || return $?
    python3 -B scripts/ci/tests/test-build-cw-release-dir.py || return $?
    # The CLI's own tests count as this shard's tests (#4405).
    SHARD_TESTS=$(( ${SHARD_TESTS:-0} + 1 ))
  fi
  if shard_stage checks && { selected rust_workspace || selected rust_pkg_codewire_cli \
      || selected rust_pkg_codewire_cli_bin || selected rust_pkg_codewire_admin_proto \
      || selected rust_pkg_codewire_proto; }; then
    scripts/ci/tests/test-admin-proto-boundary.sh --cli-dependencies
  fi
  if shard_stage checks && { selected rust_workspace || selected rust_pkg_codewire_protected_store \
      || selected rust_pkg_codewire_orchestration || selected rust_pkg_codewire_orchestration_core \
      || selected rust_pkg_codewire_orchestration_worker; }; then
    scripts/ci/tests/test-openbao-only-secret-authority.sh --production-features
  fi
  if shard_stage checks && selected rust_pkg_codewire_metal_worker; then
    queue_feature_check_batch metal-worker-m4 \
      'scripts/runtime/tests/test-metal-worker-m4-security-parity.sh'
  fi
  if selected rust_workspace || selected rust_pkg_codewire_protected_store; then
    # Platform primitives are optional; default workspace/package tests alone
    # do not promise that their tests or warning-denied targets are exercised.
    if shard_stage checks; then
      queue_feature_check_batch leg \
        'cargo clippy --locked -p codewire-protected-store --features platform --all-targets -- -D warnings'
    fi
    shard_test protected-store-platform '' \
      -p codewire-protected-store --features platform --all-targets
  fi
  if selected rust_workspace || selected rust_pkg_codewire_credential_broker; then
    # Exercise the isolated platform build explicitly; the default local
    # feature cannot qualify platform admission or its production graph.
    if shard_stage checks; then
      queue_feature_check_batch credential-broker \
        'scripts/ci/tests/test-openbao-only-secret-authority.sh --production-broker-features && cargo clippy --locked -p codewire-credential-broker --no-default-features --features platform --all-targets -- -D warnings'
    fi
    shard_test credential-broker-platform '' \
      -p codewire-credential-broker --no-default-features --features platform --all-targets
  fi
  if selected rust_workspace || selected rust_pkg_codewire_server_core \
      || selected rust_pkg_codewire_orchestration || selected rust_pkg_codewire_orchestration_core \
      || selected rust_pkg_codewire_orchestration_worker; then
    # The shared projected-Pod verifier is opt-in. Exercise its real feature
    # and focused identity tests without depending on workspace unification.
    if shard_stage checks; then
      queue_feature_check_batch server-core \
        'cargo clippy --locked -p codewire-server-core --features kubernetes-identity --all-targets -- -D warnings'
    fi
    shard_test server-core-kubernetes-identity '-E test(pod_identity::)' \
      -p codewire-server-core --features kubernetes-identity --lib -- pod_identity::
  fi
  if selected rust_workspace || selected rust_pkg_codewire_credential_service; then
    if shard_stage checks; then
      queue_feature_check_batch credential-service \
        'scripts/ci/tests/test-openbao-only-secret-authority.sh --production-service-features && cargo clippy --locked -p codewire-credential-service --features enrollment --all-targets -- -D warnings'
    fi
    shard_test credential-service-enrollment '' \
      -p codewire-credential-service --features enrollment --all-targets
  fi
  if selected rust_workspace || selected rust_pkg_codewire_cli_bin; then
    run_host_interface_refusal
  fi
  if selected rust_workspace || selected rust_pkg_codewire_daemon; then
    run_daemon_stock_gh
  fi
  if selected rust_pkg_codewire_oidc; then
    if shard_stage checks; then
      queue_feature_check_batch leg \
        'cargo check -p codewire-oidc --no-default-features && cargo run -p codewire-oidc --example in_memory >/dev/null'
    fi
    shard_test oidc-axum '' -p codewire-oidc --features axum
  fi
  if selected rust_workspace || selected rust_pkg_codewire_client_ffi; then
    # The Swift bindings committed under apps/ios match the crate (#3825).
    shard_test client-ffi-swift-bindings '-E test(swift_bindings_tests::)' \
      -p codewire-client-ffi --features bindgen --lib -- swift_bindings_tests::
  fi
  if [ "$RUST_SHARD_STAGE" = archives ]; then
    build_shard_archive_batches || return $?
  elif [ "${FEATURE_CHECK_QUEUE:-false}" = true ]; then
    run_feature_check_batches || return $?
  fi
  # The features job is dispatched only when a token in
  # scripts/ci/select/feature-graph-tokens is selected, so there a run that
  # tested nothing is an error, never a green (#4405). Building the archives
  # with nothing selected is not: the job then does not run. A selected step
  # whose archive is missing already fails (extract_shard_archive).
  if [ "$RUST_SHARD_STAGE" != checks ] && [ "$RUST_SHARD_STAGE" != archives ] \
      && [ "${SHARD_TESTS:-0}" = "$feature_tests_before" ] && [ "${RUST_TRANSPORT_SHARD:-all}" = features ]; then
    echo '::error::Rust / transport feature graphs ran no test: its selection names no package this shard tests, or a selected step ran nothing' >&2
    return 1
  fi
  # A full local run (RUST_TRANSPORT_SHARD=all) whose selection has no
  # feature-graph package says so.
  if [ "$RUST_SHARD_STAGE" != checks ] && [ "${SHARD_TESTS:-0}" = "$feature_tests_before" ]; then
    local notice='no feature-graph package selected; nothing to run'
    echo "::notice::Rust / transport feature graphs: $notice"
    [ -z "${GITHUB_STEP_SUMMARY:-}" ] || printf 'Rust / transport feature graphs: %s\n' "$notice" >>"$GITHUB_STEP_SUMMARY"
  fi
}

run_rust_curated_locks() {
  scripts/ci/tests/test-curated-rust-locks.sh
}

run_rust_compile() {
  scripts/ci/verify/compile-all-targets.sh
}

# The tailnet client's own proofs against the real relay binary: two Rust
# DERP clients relay a packet through it, and two Conns tunnel through it.
run_tailnet_real_derp() {
  CODEWIRE_DERP_BIN="$(realpath "$1")" shard_test tailnet-real-derp \
    '--run-ignored only -E test(=conn::tests::real_derp_tunnel)|test(=derp::tests::derp_interop_relay_two_rust_clients_via_server_binary)' \
    -p codewire-tailnet --lib -- --ignored --exact \
    conn::tests::real_derp_tunnel derp::tests::derp_interop_relay_two_rust_clients_via_server_binary
}

run_derp_contract() {
  # The packages shard builds this binary in its own job. Build it here so the
  # local-vmm shard stands alone; under "all" the graph already built it.
  # Compile once: the archives stage builds it into RUST_SHARD_ARCHIVES, and
  # the tests stage runs the contract against that build.
  local derp="$CARGO_DEBUG_DIR/codewire-derp"
  case "$RUST_SHARD_STAGE" in
    checks) return 0 ;;
    archives)
      cargo build --locked -p codewire-derp --bin codewire-derp || return $?
      install -m 0755 "$derp" "$RUST_SHARD_ARCHIVES/codewire-derp"
      run_tailnet_real_derp "$derp"
      return
      ;;
    tests)
      derp="$RUST_SHARD_ARCHIVES/codewire-derp"
      [ -x "$derp" ] || {
        echo '::error::no codewire-derp in the shard archives; the build runner built none for this selection' >&2
        return 1
      }
      ;;
    *) cargo build --locked -p codewire-derp --bin codewire-derp || return $? ;;
  esac
  local port=$((61000 + (${GITHUB_RUN_ID:-$$} % 4000)))
  local log_dir="${RUNNER_TEMP:-$ROOT/.tmp}/codewire-derp-contract-${GITHUB_RUN_ID:-$$}"
  mkdir -p "$log_dir"
  (
    PORT="$port" TLS_PORT='' STUN_PORT=-1 RUST_LOG=info \
      "$derp" > "$log_dir/derp.log" 2>&1 &
    local pid=$!
    trap 'kill "$pid" 2>/dev/null || true' EXIT
    local _
    for _ in $(seq 1 45); do
      if curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
        break
      fi
      if ! kill -0 "$pid" 2>/dev/null; then
        cat "$log_dir/derp.log" >&2
        exit 1
      fi
      sleep 1
    done
    if ! curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null; then
      cat "$log_dir/derp.log" >&2
      exit 1
    fi
    (
      cd tests/contract
      DERP_BASE_URL="http://127.0.0.1:${port}/derp" GOWORK=off \
        go test -count=1 -v \
          -run '^TestRawHTTPUpgradeRelaysTailscaleGoClients$' ./derp/... \
          | tee "$log_dir/derp-contract.log"
      DERP_BASE_URL="http://127.0.0.1:${port}/derp" DERP_WEBSOCKET=1 \
        GOWORK=off go test -tags ts_debug_websockets -count=1 -v \
        -run '^TestWebSocketFallbackRelaysTailscaleGoClients$' ./derp/... \
        | tee "$log_dir/derp-websocket-contract.log"
    )
    local logfile
    for logfile in "$log_dir/derp-contract.log" \
        "$log_dir/derp-websocket-contract.log"; do
      if grep -Eq -- '--- SKIP' "$logfile" \
        || ! grep -Eq -- '^[[:space:]]*--- PASS:' "$logfile"; then
        echo "::error::DERP contract reported a skip or no executed test: ${logfile}"
        exit 1
      fi
    done
  )
  run_tailnet_real_derp "$derp"
}

privileged_mount_namespace_available() {
  if [[ "$(id -u)" == 0 ]]; then
    unshare --mount true 2>/dev/null
  else
    sudo -n unshare --mount true 2>/dev/null
  fi
}

# The static guest's reproducibility proof (two fresh release musl builds)
# runs for the guest's own build inputs and on every push to main, as the
# selector's static_guest_proof says (infra#1534). A selection without
# static_guest_proof_omittable, from an older selector, keeps it.
static_guest_proof_runs() {
  selected static_guest_proof || ! selected static_guest_proof_omittable
}

run_transport() {
  if rust_shard packages; then
    run_rust_packages transport_pkg_
  fi
  rust_shard local-vmm || return 0
  check_shard_stage || return $?
  local -a checks=()
  if shard_stage tests && { selected transport_pkg_codewire_local_vmm || selected transport_pkg_codewire_vmm_guest_probe; }; then
    python3 -B scripts/dev/test-cw-runtime-image.py
    python3 -B scripts/dev/test-cli-native-managed.py --self-test
    python3 -B scripts/dev/test-cli-native-update.py --self-test
    python3 -B scripts/ci/tests/test-native-managed-update-entrypoint.py
  fi
  if selected transport_pkg_codewire_local_vmm; then
    ! shard_stage tests || python3 crates/codewire-local-vmm/macos-vz-runner/Tests/test_static_contract.py
    ! shard_stage checks || checks+=(scripts/ci/verify/check-darwin-cross.sh)
  fi
  if selected transport_pkg_codewire_vmm_guest_probe; then
    # These kernel fixtures need a private mount namespace, which only root
    # with CAP_SYS_ADMIN (directly or through sudo -n) can create. An
    # unprivileged CI container cannot; it says so instead of passing. Their
    # archives are built whatever the test job's privilege turns out to be.
    if [ "$RUST_SHARD_STAGE" = archives ] || { shard_stage tests && privileged_mount_namespace_available; }; then
      shard_test guest-probe-live-mount \
        '--run-ignored only -E test(=cw_runtime_publisher::tests::live_runtime_readonly_mount_exposes_new_members_without_replacing_old_bytes)' \
        -p codewire-vmm-guest-probe --lib -- --ignored --exact \
        cw_runtime_publisher::tests::live_runtime_readonly_mount_exposes_new_members_without_replacing_old_bytes
      shard_test guest-probe-live-launcher \
        '--run-ignored only -E test(=source_launcher_login_shell_selects_a_b_a_on_readonly_mounts)' \
        -p codewire-vmm-guest-probe --test cw-runtime-live -- --ignored --exact \
        source_launcher_login_shell_selects_a_b_a_on_readonly_mounts
    elif shard_stage tests; then
      echo '::notice::guest-probe kernel fixtures not run: no CAP_SYS_ADMIN here; run this shard on a workstation with sudo'
    fi
    if shard_stage checks && static_guest_proof_runs; then
      checks+=('scripts/ci/verify/build-local-vmm-initramfs.sh --verify')
    fi
  fi
  run_builds_side_by_side "${checks[@]}" || return $?  # No shared build (infra#1534, A5a).
  if selected transport_derp_contract; then
    run_derp_contract
  fi
}

install_caddy() {
  local version="${CADDY_VERSION:-2.10.2}"
  mkdir -p "$HOME/.local/bin"
  (
    cd /tmp
    curl -fsSLO "https://github.com/caddyserver/caddy/releases/download/v${version}/caddy_${version}_linux_amd64.tar.gz"
    curl -fsSLO "https://github.com/caddyserver/caddy/releases/download/v${version}/caddy_${version}_checksums.txt"
    grep "caddy_${version}_linux_amd64.tar.gz" \
      "caddy_${version}_checksums.txt" | sha512sum -c -
    tar -xzf "caddy_${version}_linux_amd64.tar.gz" caddy
    install caddy "$HOME/.local/bin/caddy"
  )
  export PATH="$HOME/.local/bin:$PATH"
}

# The cw runtime probe runs in a sandbox as the workspace user (UID and GID
# 1000), and its kernel fixture requires that identity. Hosted jobs run as
# root, where the fixture failed and cancelled every Edge/Kind run. Run it
# there as that user, on a private copy of the committed tree it can write to.
# Like the Pod's home, every directory above the copy must be owned by root or
# that user and writable by neither group nor others; the job's temporary
# directory is world-writable (/tmp is 1777), so the copy goes in a fresh
# root-owned directory directly under PARENT (the filesystem root).
run_kind_cw_runtime_probe_fixture() {
  local parent="${1:-/}"
  if [[ "$(id -u)" != 0 ]]; then
    python3 -B scripts/ci/tests/test-kind-cw-runtime-probe.py
    return
  fi
  local scratch status=0
  scratch="$(mktemp -d "${parent%/}/codewire-cw-probe-fixture.XXXXXX")"
  {
    chmod 0755 "$scratch" \
      && mkdir "$scratch/tree" \
      && git archive --format=tar HEAD | tar -x -C "$scratch/tree" \
      && mkdir "$scratch/tree/.tmp" \
      && chown -R 1000:1000 "$scratch/tree" \
      && (cd "$scratch/tree" && HOME="$scratch/tree/.tmp" setpriv --reuid=1000 --regid=1000 --clear-groups \
            python3 -B scripts/ci/tests/test-kind-cw-runtime-probe.py)
  } || status=$?
  rm -rf -- "$scratch"
  return "$status"
}

run_edge() {
  (
  isolate_kind_fixture_environment
  install_caddy
  caddy validate --config Caddyfile --adapter caddyfile
  caddy validate --config Caddyfile.docker --adapter caddyfile
  local file pattern
  for file in Caddyfile Caddyfile.docker; do
    grep -qF '*.codewire.localhost {' "$file"
    grep -qF '@billing path /api/webhooks/stripe' "$file"
    grep -qF '/codewire.admin.v1.BillingCatalogService/*' "$file"
    grep -qF '/codewire.console.v1.BillingService/*' "$file"
    for pattern in \
        /api/v1/admin/billing /api/v1/billing/plans \
        '/api/v1/organizations/[^/]+/billing' \
        '/api/v1/organizations/[^/]+/environments/usage'; do
      if grep -qF "$pattern" "$file"; then
        echo "::error file=${file}::retired billing REST matcher remains: ${pattern}"
        return 1
      fi
    done
    grep -qF '/api/webhooks/stripe' "$file"
    grep -qF 'handle /api/* {' "$file"
    grep -qE 'reverse_proxy (localhost|127.0.0.1):8084' "$file"
    if grep -qE 'reverse_proxy (localhost|127.0.0.1):8080' "$file"; then
      echo "::error file=${file}::edge routes API traffic to the retired Go server"
      return 1
    fi
  done
  python3 scripts/checks/repo_checks.py connect-edge-routing --self-test
  )
}

# The Kind tool tests run with Edge static verification when the trusted
# selection asks for them (#3119 R8). A selection from an older trusted
# selector has no kind_tools_omittable and keeps them.
kind_tools_selected() {
  selected kind_tools || ! selected kind_tools_omittable
}

run_edge_family() {
  run_edge
  if kind_tools_selected; then
    run_kind_tools
  else
    echo 'Kind tool tests: not selected; no Kind tool or input they read changed'
  fi
}

# The Kind tool tests are independent; run_side_by_side runs them side by
# side. The developer-profile suite, about three minutes of tests in order,
# runs as six disjoint shards that together run every test, longest first.
run_kind_tools() {
  (
  isolate_kind_fixture_environment
  run_side_by_side <<'STEPS'
  CODEWIRE_TEST_SHARD=0/6 python3 -B scripts/ci/tests/test-kind-dev-profile.py
  CODEWIRE_TEST_SHARD=1/6 python3 -B scripts/ci/tests/test-kind-dev-profile.py
  CODEWIRE_TEST_SHARD=2/6 python3 -B scripts/ci/tests/test-kind-dev-profile.py
  CODEWIRE_TEST_SHARD=3/6 python3 -B scripts/ci/tests/test-kind-dev-profile.py
  CODEWIRE_TEST_SHARD=4/6 python3 -B scripts/ci/tests/test-kind-dev-profile.py
  CODEWIRE_TEST_SHARD=5/6 python3 -B scripts/ci/tests/test-kind-dev-profile.py
  scripts/ci/tests/test-kind-e2e-cleanup.sh
  scripts/ci/tests/test-kind-e2e-suites.sh
  scripts/ci/tests/test-kind-e2e-fresh-tree.sh
  run_kind_cw_runtime_probe_fixture
  python3 -B scripts/ci/tests/test-kind-cluster-profiles.py
  python3 -B scripts/ci/tests/test-kind-profile-artifacts.py
  python3 -B scripts/ci/tests/test-kind-profile-gate.py
  scripts/ci/tests/test-kind-forwards.sh
  scripts/ci/tests/test-kind-trust-roots.sh
  python3 -B scripts/ci/tests/test-kind-codex-session.py
  python3 -B scripts/ci/tests/test-kind-codex-login.py
  python3 -B scripts/ci/tests/test-kind-claude-login.py
  python3 -B scripts/ci/tests/test-kind-credentials.py
STEPS
  )
}

run_release() {
  # Every step is independent; run_side_by_side runs them side by side. The
  # image builder's test runs as its four parts, longest first.
  run_side_by_side <<'STEPS'
  scripts/ci/tests/test-build-push-image.sh kind
  scripts/ci/tests/test-build-push-image.sh support
  scripts/ci/tests/test-build-push-image.sh publish
  scripts/ci/tests/test-build-push-image.sh builds
  scripts/ci/tests/test-base-image-source.sh
  scripts/ci/tests/test-apt-get-with-retry.sh
  scripts/ci/tests/test-build-cw-linux.sh
  scripts/ci/tests/test-build-cw-windows.sh
  scripts/ci/tests/test-run-rust-build.sh
  scripts/ci/tests/test-fetch-openbao-ghcr-credentials.sh
  scripts/ci/tests/test-fetch-openbao-harbor-credentials.sh
  scripts/ci/tests/test-fetch-openbao-github-mirror-credentials.sh
  scripts/ci/tests/test-forgejo-action-mirrors.sh
  scripts/ci/tests/test-harbor-runtime-pull-contract.sh
  scripts/ci/tests/test-verify-release-tag-ref.sh
  scripts/ci/tests/test-verify-release-tag-receipt.sh
  scripts/ci/tests/test-require-production-accepted.sh
  scripts/ci/tests/test-wait-for-production-accepted.sh
  scripts/ci/tests/test-deploy-prod-helpers.sh
  scripts/ci/tests/test-find-pending-release.sh
  python3 -B scripts/ci/tests/test-release-turn.py
  scripts/ci/tests/test-verify-release-support-pair.sh
  scripts/ci/tests/test-check-release-readiness.sh
  python3 -B scripts/ci/tests/test-check-runtime-image-pins.py
  scripts/ci/tests/test-mirror-git-tags.sh
  scripts/ci/tests/test-check-mirror-content.sh
  scripts/ci/tests/test-mint-github-app-token.sh
  scripts/ci/tests/test-github-app-scope.sh
  scripts/ci/tests/test-copy-image-to-ghcr.sh
  scripts/ci/tests/test-dispatch-deploy-dev.sh
  scripts/ci/tests/test-fetch-forgejo-deploy-dev-token.sh
  scripts/ci/tests/test-dispatch-deploy-prod.sh
  scripts/ci/tests/test-publish-image-to-ghcr.sh
  scripts/ci/tests/test-publish-image-to-harbor.sh
  scripts/ci/tests/test-image-scan-login.sh
  scripts/ci/tests/test-install-image-scan-tools.sh
  scripts/ci/tests/test-scan-runtime-image-os.sh
  scripts/ci/tests/test-alias-support-pair.sh
  scripts/ci/tests/test-sign-runtime-image-set.sh
  scripts/ci/tests/test-sign-support-image-set.sh
  scripts/ci/tests/test-egress-image-tag.sh
  python3 -B scripts/ci/tests/test-verify-fp-reuse.py
  python3 -B scripts/ci/tests/test-publish-release-manifest.py
  scripts/ci/tests/test-verify-runtime-image-signatures.sh
  scripts/ci/tests/test-verify-support-image-signatures.sh
  scripts/ci/tests/test-workspace-image-pin-verify.sh
  scripts/ci/tests/test-resolve-published-support-pair.sh
  scripts/ci/tests/test-run-skopeo-container.sh
  scripts/ci/tests/test-fetch-pinned.sh
  python3 -B scripts/ci/tests/test-download-workflow-artifact.py
  scripts/ci/tests/test-support-images-workflow.sh
  scripts/ci/tests/test-run-workspace-contract-on-image.sh
  scripts/ci/tests/test-propose-workspace-image-pin.sh
  python3 -B scripts/ci/tests/test-bump-workspace-agents.py
  scripts/ci/tests/test-propose-workspace-agents-bump.sh
  scripts/ci/tests/test-fetch-openbao-workspace-agents-bot-token.sh
  scripts/ci/tests/test-propose-egress-image-pin.sh
  scripts/ci/tests/test-egress-image-pin-verify.sh
  scripts/ci/tests/test-propose-metal-worker-image-pin.sh
  scripts/ci/tests/test-metal-worker-image-pin-verify.sh
  scripts/ci/tests/test-propose-pod-runtime-image-pin.sh
  scripts/ci/tests/test-pod-runtime-image-pin.sh
  scripts/ci/tests/test-kvm-device-plugin-image-pin.sh
  scripts/ci/tests/test-fetch-openbao-workspace-pin-bot-token.sh
  scripts/ci/tests/test-fetch-openbao-git-signing-token.sh
  python3 -B scripts/ci/tests/test-openbao-ssh-git-signer.py
  python3 -B scripts/ci/tests/test-sdk-release-workflow.py
  python3 -B scripts/ci/tests/test-scorecard-workflow.py
  python3 -B scripts/ci/tests/test-fuzz-workflow.py
  python3 -B scripts/ci/tests/test-codeql-workflow.py
  python3 -B scripts/ci/tests/test-nix-flake-workflow.py
  python3 scripts/ci/tests/test-image-bundle.py
  python3 -B scripts/ci/tests/test-runtime-dockerignore-closures.py
  scripts/ci/tests/test-deploy-prod-workflow.sh
  python3 scripts/checks/repo_checks.py production-source-ownership --self-test
STEPS
}

download_ci_tool() {
  local url="$1" output="$2"
  curl --fail --silent --show-error --location \
    --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 20 \
    --output "$output" "$url"
}

install_kustomize() {
  local version="${KUSTOMIZE_VERSION:-v5.4.3}" download
  mkdir -p "$HOME/.local/bin"
  # Deploy and Security can install it at once (run_tooling): each downloads
  # into its own directory and replaces the binary in one rename.
  download="$(mktemp -d "${TMPDIR:-/tmp}/kustomize.XXXXXX")"
  (
    cd "$download"
    download_ci_tool \
      "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize/${version}/kustomize_${version}_linux_amd64.tar.gz" \
      "kustomize_${version}_linux_amd64.tar.gz"
    download_ci_tool \
      "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize/${version}/checksums.txt" \
      checksums.txt
    grep "kustomize_${version}_linux_amd64.tar.gz" checksums.txt | sha256sum -c -
    tar -xzf "kustomize_${version}_linux_amd64.tar.gz" kustomize
    install -m 0755 kustomize "$HOME/.local/bin/.kustomize.$$"
    mv -f "$HOME/.local/bin/.kustomize.$$" "$HOME/.local/bin/kustomize"
  ) || { rm -rf -- "$download"; return 1; }
  rm -rf -- "$download"
  export PATH="$HOME/.local/bin:$PATH"
}

install_helm() {
  local version="${HELM_VERSION:-v3.16.4}"
  local installed_version
  command -v helm >/dev/null 2>&1 || {
    echo "::error::CI runner image is missing sealed Helm ${version}" >&2
    return 1
  }
  installed_version="$(helm version --template '{{.Version}}')"
  if [ "$installed_version" != "$version" ]; then
    echo "::error::CI runner image Helm version ${installed_version} differs from ${version}" >&2
    return 1
  fi
}

run_deploy() {
  scripts/ci/tests/test-install-temporal.sh
  # Policy runs the planner's suite for its own inputs (policy-planner-tests).
  # A selection without policy (a deploy dispatch, a release tag) cannot say
  # so, and runs it here.
  if ! selected ci_plan_tests_omittable; then
    scripts/ci/plan/test.sh
  fi
  scripts/ci/tests/test-deploy-dev.sh
  scripts/ci/tests/test-build-push-runtime-images.sh
  python3 -B scripts/ci/tests/test-rerun-dev-publish.py
  python3 -B scripts/ci/tests/test-rerun-egress-pin-propose.py
  python3 -B scripts/ci/tests/test-wait-for-dev-delivery-turn.py
  python3 -B scripts/ci/tests/test-pod-runtime-build-in-flight.py
  python3 -B scripts/ci/tests/test-dev-delivery-failure.py
  install_kustomize
  python3 scripts/checks/repo_checks.py orchestration-authz --self-test

  local overlay
  for overlay in \
      deployments/k8s/base deployments/k8s/coordinator deployments/k8s/idp \
      deployments/k8s/orchestration deployments/k8s/credential-service \
      deployments/k8s/derp \
      deployments/k8s/overlays/local-kind \
      deployments/k8s/overlays/local-kind-static \
      tests/e2e/kind; do
    kustomize build "$overlay" >/dev/null
  done

  local dashboard_manifest dashboard_source
  for dashboard_source in \
      deployments/k8s/dashboard/deployment.yaml \
      deployments/k8s/overlays/local-kind/dashboard.yaml \
      deployments/k8s/overlays/local-kind-static/dashboard.yaml; do
    dashboard_manifest="$(<"$dashboard_source")"
    grep -Fq 'name: CODEWIRE_IDENTITY_ORIGIN' <<<"$dashboard_manifest"
    grep -Fq 'http://codewire-idp:8091' <<<"$dashboard_manifest"
    grep -Fq 'automountServiceAccountToken: false' <<<"$dashboard_manifest"
    grep -Fq 'allowPrivilegeEscalation: false' <<<"$dashboard_manifest"
    grep -Fq 'drop: ["ALL"]' <<<"$dashboard_manifest"
    grep -Fq 'readOnlyRootFilesystem: true' <<<"$dashboard_manifest"
    grep -Fq 'runAsUser: 65532' <<<"$dashboard_manifest"
    grep -Fq 'runAsGroup: 65532' <<<"$dashboard_manifest"
    grep -Fq 'type: RuntimeDefault' <<<"$dashboard_manifest"
  done

  install_helm
  # The Codewire chart renders what the Kustomize trees render (#2908).
  python3 -B scripts/ci/tests/test-deploy-helm-chart.py
  # Self-hosted Amazon EKS CloudFormation policy + Helm render matrix (#6706).
  scripts/ci/tests/test-deploy-aws-eks.sh
  # Every service on the services image runs non-root and read-only, with
  # no privilege escalation or capabilities; the check lists any exception
  # (#5505).
  python3 -B scripts/ci/tests/test-deploy-service-hardening.py
  scripts/ci/tests/test-deploy-mesh-ingress-protocol.sh
  local default_mesh_render
  default_mesh_render="$(helm template test apps/cli/charts/codewire-mesh \
    --set mesh.baseURL=https://mesh.test)"
  grep -Fq 'command: ["codewire-mesh"]' <<<"$default_mesh_render"
  grep -Fq -- '- "--base-url=https://mesh.test"' <<<"$default_mesh_render"
  if grep -Fq -- '--database-url' <<<"$default_mesh_render" ||
      grep -Fq 'exec codewire-mesh' <<<"$default_mesh_render" ||
      grep -Fq 'command: ["sh"' <<<"$default_mesh_render"; then
    echo "::error::Mesh deployment rendered a shell or database credential argv path"
    return 1
  fi
  if grep -Fq 'prelaunch-retire-legacy-auth' <<<"$default_mesh_render"; then
    echo "::error::retired Mesh legacy-auth command rendered"
    return 1
  fi
  # Mesh keeps no files, so no volume ties it to a node, and one in-memory
  # registry must never be served by two pods (codewire#3542).
  if grep -Fq 'kind: PersistentVolumeClaim' <<<"$default_mesh_render" ||
      grep -Fq 'mountPath: /data' <<<"$default_mesh_render"; then
    echo "::error::Mesh rendered a data volume"
    return 1
  fi
  grep -Fq 'type: Recreate' <<<"$default_mesh_render"
  if grep -Fq 'kind: PodDisruptionBudget' <<<"$default_mesh_render" ||
      grep -Fq 'name: NATS_URL' <<<"$default_mesh_render"; then
    echo "::error::one Mesh replica without NATS rendered a budget or NATS"
    return 1
  fi
  local mesh_replicas_render
  if mesh_replicas_render="$(helm template codewire-mesh-replicas-canary \
      apps/cli/charts/codewire-mesh \
      --set mesh.baseURL=https://mesh.test --set replicaCount=2 2>&1)"; then
    echo "::error::Mesh rendered two replicas without a shared registry"
    return 1
  fi
  # Any other render failure would also land here: require the guard's own.
  grep -Fq 'replicaCount above 1 requires nats.url' <<<"$mesh_replicas_render"
  # With NATS, replicas share the registry: they roll one at a time, spread
  # over nodes, keep one serving through a drain, and sign in as Mesh's own
  # NATS user (codewire#3542).
  local mesh_shared_render
  mesh_shared_render="$(helm template codewire-mesh-shared-canary \
    apps/cli/charts/codewire-mesh \
    --set mesh.baseURL=https://mesh.test --set replicaCount=2 \
    --set nats.url=nats://nats.test:4222 --set nats.kvReplicas=3 \
    --set nats.loginSecret=synthetic-nats-login-canary)"
  grep -Fq 'type: RollingUpdate' <<<"$mesh_shared_render"
  grep -Fq 'maxUnavailable: 0' <<<"$mesh_shared_render"
  grep -Fq 'kind: PodDisruptionBudget' <<<"$mesh_shared_render"
  grep -Fq 'topologyKey: kubernetes.io/hostname' <<<"$mesh_shared_render"
  grep -Fq 'path: /readyz' <<<"$mesh_shared_render"
  grep -Fq 'value: "nats://nats.test:4222"' <<<"$mesh_shared_render"
  grep -Fq 'value: "3"' <<<"$mesh_shared_render"
  grep -Fq 'name: synthetic-nats-login-canary' <<<"$mesh_shared_render"
  grep -Fq 'key: user' <<<"$mesh_shared_render"
  grep -Fq 'key: password' <<<"$mesh_shared_render"
  grep -Fq 'path: /healthz' <<<"$mesh_shared_render"
  if grep -Fq 'type: Recreate' <<<"$mesh_shared_render"; then
    echo "::error::Mesh replicas sharing NATS rendered a Recreate rollout"
    return 1
  fi
  local mesh_nats_no_login_render
  if mesh_nats_no_login_render="$(helm template codewire-mesh-no-login-canary \
      apps/cli/charts/codewire-mesh \
      --set mesh.baseURL=https://mesh.test --set nats.url=nats://nats.test:4222 2>&1)"; then
    echo "::error::Mesh rendered NATS without its own login"
    return 1
  fi
  grep -Fq 'nats.url requires nats.loginSecret' <<<"$mesh_nats_no_login_render"
  # Helm deletes what a chart stops rendering, and the clusters' deletion
  # guard refuses that for claims, namespaces, CRDs and CNPG clusters
  # (codewire#3542).
  python3 scripts/checks/repo_checks.py chart-deletion-guard --self-test
  python3 scripts/checks/repo_checks.py chart-deletion-guard
  local dev_mesh_render database_reference_canary_render
  dev_mesh_render="$(helm template codewire-mesh-dev apps/cli/charts/codewire-mesh \
    -f deployments/k8s/mesh-dev/values.yaml \
    --set image.repository=registry.test/codewire/mesh --set image.tag=test)"
  grep -q 'mesh.codewire-dev.sh' <<<"$dev_mesh_render"
  grep -Fq 'command: ["codewire-mesh"]' <<<"$dev_mesh_render"
  if grep -Fq -- '--database-url' <<<"$dev_mesh_render" ||
      grep -Fq 'exec codewire-mesh' <<<"$dev_mesh_render" ||
      grep -Fq 'command: ["sh"' <<<"$dev_mesh_render"; then
    echo "::error::hosted Mesh deployment rendered a shell or database credential argv path"
    return 1
  fi
  grep -Fq 'name: DATABASE_URL' <<<"$dev_mesh_render"
  grep -Fq 'name: codewire-mesh-db-app' <<<"$dev_mesh_render"
  grep -Fq 'name: CODEWIRE_MESH_AUTHORIZATION_URL' <<<"$dev_mesh_render"
  grep -Fq 'https://codewire-orchestration.dev.svc.cluster.local:8088' <<<"$dev_mesh_render"
  grep -Fq 'name: CODEWIRE_MESH_AUTHORIZATION_TLS_ROOTS_FILE' <<<"$dev_mesh_render"
  grep -Fq 'name: codewire-orchestration-internal-roots' <<<"$dev_mesh_render"
  grep -Fq 'name: CODEWIRE_MESH_AUTHORIZATION_HMAC_SECRET' <<<"$dev_mesh_render"
  grep -Fq 'name: codewire-mesh-coordinator' <<<"$dev_mesh_render"
  grep -Fq 'nginx.ingress.kubernetes.io/backend-protocol: "GRPC"' <<<"$dev_mesh_render"
  grep -Fq 'path: /codewire\.internal\.v1\.MeshCoordinatorService/' <<<"$dev_mesh_render"
  database_reference_canary_render="$(helm template codewire-mesh-canary \
    apps/cli/charts/codewire-mesh \
    --set mesh.baseURL=https://mesh.test \
    --set database.enabled=true \
    --set database.secretName=synthetic-database-credential-canary \
    --set database.uriKey=synthetic-database-uri-key-canary \
    --set meshAuthorization.url=https://authorization.test:8088 \
    --set meshAuthorization.tlsRootsConfigMap=synthetic-internal-roots \
    --set meshAuthorization.hmacSecretRef.name=synthetic-hmac-secret)"
  grep -Fq 'name: synthetic-database-credential-canary' \
    <<<"$database_reference_canary_render"
  grep -Fq 'key: synthetic-database-uri-key-canary' \
    <<<"$database_reference_canary_render"
  if grep -Fq -- '--database-url' <<<"$database_reference_canary_render" ||
      grep -Fq 'exec codewire-mesh' <<<"$database_reference_canary_render" ||
      grep -Fq 'command: ["sh"' <<<"$database_reference_canary_render"; then
    echo "::error::synthetic database reference entered the Mesh argv path"
    return 1
  fi
  if helm template codewire-mesh-tls-canary apps/cli/charts/codewire-mesh \
      --set mesh.baseURL=https://mesh.test \
      --set meshAuthorization.url=https://authorization.test:8088 \
      --set meshAuthorization.hmacSecretRef.name=synthetic-hmac-secret >/dev/null 2>&1; then
    echo "::error::an https Mesh authorization URL rendered without its public roots"
    return 1
  fi
  if helm template codewire-mesh-plaintext-canary apps/cli/charts/codewire-mesh \
      --set mesh.baseURL=https://mesh.test \
      --set meshAuthorization.url=http://authorization.test:8085 \
      --set meshAuthorization.tlsRootsConfigMap=synthetic-internal-roots \
      --set meshAuthorization.hmacSecretRef.name=synthetic-hmac-secret >/dev/null 2>&1; then
    echo "::error::a plaintext Mesh authorization URL rendered"
    return 1
  fi
  local mesh_tls_render
  mesh_tls_render="$(helm template codewire-mesh-tls apps/cli/charts/codewire-mesh \
    --set mesh.baseURL=https://mesh.test \
    --set meshAuthorization.url=https://authorization.test:8088 \
    --set meshAuthorization.tlsRootsConfigMap=synthetic-internal-roots \
    --set meshAuthorization.hmacSecretRef.name=synthetic-hmac-secret)"
  grep -Fq 'name: CODEWIRE_MESH_AUTHORIZATION_TLS_ROOTS_FILE' <<<"$mesh_tls_render"
  grep -Fq 'name: synthetic-internal-roots' <<<"$mesh_tls_render"
  if helm template codewire-mesh-internal-tls-cert-only apps/cli/charts/codewire-mesh \
      --set mesh.baseURL=https://mesh.test \
      --set internalTls.certificate.enabled=true >/dev/null 2>&1; then
    echo "::error::Mesh internalTls.certificate.enabled rendered without internalTls.enabled"
    return 1
  fi
  if helm template codewire-mesh-internal-tls-no-secret apps/cli/charts/codewire-mesh \
      --set mesh.baseURL=https://mesh.test \
      --set internalTls.enabled=true \
      --set internalTls.secretName= >/dev/null 2>&1; then
    echo "::error::Mesh internalTls.enabled rendered without internalTls.secretName"
    return 1
  fi
  local mesh_internal_tls_render
  mesh_internal_tls_render="$(helm template codewire-mesh apps/cli/charts/codewire-mesh \
    --namespace dev \
    --set mesh.baseURL=https://mesh.test \
    --set internalTls.enabled=true \
    --set internalTls.certificate.enabled=true)"
  grep -Fq 'name: CODEWIRE_MESH_INTERNAL_TLS_ADDR' <<<"$mesh_internal_tls_render"
  grep -Fq 'name: CODEWIRE_MESH_INTERNAL_TLS_CERT_FILE' <<<"$mesh_internal_tls_render"
  grep -Fq 'name: CODEWIRE_MESH_INTERNAL_TLS_KEY_FILE' <<<"$mesh_internal_tls_render"
  grep -Fq 'name: internal-tls' <<<"$mesh_internal_tls_render"
  grep -Fq 'codewire-mesh-http.dev.svc.cluster.local' <<<"$mesh_internal_tls_render"
  python3 scripts/checks/repo_checks.py production-source-ownership --self-test
}

run_security() {
  if selected security_dev_smoke_auth; then
    scripts/runtime/tests/test-with-dev-smoke-auth.sh
    scripts/runtime/tests/test-with-dev-personal-walk.sh
    scripts/runtime/tests/test-with-prod-smoke-auth.sh
  fi
  if selected security_idp_kek; then
    install_kustomize
    python3 scripts/checks/repo_checks.py idp-signing-kek-isolation
  fi
  if selected security_js; then
    scripts/checks/security/audit-js-supply-chain.sh
    # The noVNC bundle rebuilt from its vendored sources with the locked
    # esbuild; the self-test also proves a changed byte fails (#3223).
    install_bun_dependencies
    scripts/checks/security/check-novnc-bundle.sh --self-test
    # The Umami tracker extracted again from its pinned image layer, and the
    # public pages' before-send hook (infra#2677).
    scripts/checks/security/check-vendor-images.sh --self-test
    bun test packages/codewire-design/analytics.test.js
  fi
  if selected security_go; then
    local module
    for module in "${GO_MODULE_DIRS[@]}"; do
      (cd "$module" && GOWORK=off go mod verify)
    done
    local go_bin
    go_bin="$(go env GOPATH)/bin"
    export PATH="$go_bin:$PATH"
    go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
    go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
    go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0
    for module in "${GO_MODULE_DIRS[@]}"; do
      (cd "$module" && GOWORK=off govulncheck ./...)
    done
    staticcheck -checks 'all,-SA1019,-ST1000,-ST1003' \
      "${GO_PACKAGE_PATTERNS[@]}"
    gosec -no-fail -quiet "${GO_PACKAGE_PATTERNS[@]}"
  fi
}

# Families that compile share the workstation's local compiler cache. Policy
# families run cache-selection fixtures and must see the caller's environment.
case "$FAMILY" in
  contracts|go-support|web|rust|rust-transport|rust-compile|transport)
    select_local_rust_cache "$ROOT" || true
    ;;
esac

# Policy runs its script tests side by side, and the processes they start
# used two to four times the guest's share: 28 cores at p95 against 8, and
# 701 s of host CPU pressure in one 959 s job, which failed the tests' own
# wall-clock bounds (infra#1534 step G). In CI it is pinned to twice its share.
if [[ "$FAMILY" == policy-core && -z "${CODEWIRE_POLICY_CPU_CAP:-}" ]]; then
  # shellcheck source=scripts/ci/setup/cpu-share.sh
  source "$ROOT/scripts/ci/setup/cpu-share.sh"
  policy_cpus="$(ci_cpu_cap_list 2)"
  if [ -n "$policy_cpus" ]; then
    if command -v taskset >/dev/null; then
      echo "[policy] pinned to CPUs $policy_cpus (twice the share of ${CODEWIRE_CI_CPU_SHARE})"
      CODEWIRE_POLICY_CPU_CAP="$policy_cpus" exec taskset -c "$policy_cpus" "$ROOT/scripts/ci/verify/run-product-verification.sh" "$@"
    fi
    echo '::warning::taskset is missing; Policy runs on every CPU' >&2
  fi
fi

case "$FAMILY" in
  policy) run_policy ;;
  policy-core) run_policy_core ;;
  policy-repo-rules|policy-ci-script-tests|policy-planner-tests) run_policy_part "$FAMILY" ;;
  policy-parts) policy_parts ;;
  tooling-parts) tooling_parts ;;
  tooling) run_tooling ;;
  policy-shell) run_shell_policy ;;
  standard) run_standard ;;
  contracts) run_contracts ;;
  go-support) run_go_support ;;
  web) run_web ;;
  docs) run_docs ;;
  dashboard-image) run_dashboard_image ;;
  ios) run_ios ;;
  ios-config) run_ios_config ;;
  sdk-go) run_sdk_go ;;
  sdk-ts) run_sdk_ts ;;
  sdk-python) run_sdk_python ;;
  confidential-script-tests) run_confidential_script_tests ;;
  dev-smoke-script-tests) run_dev_smoke_script_tests ;;
  rust) run_rust ;;
  rust-transport) run_rust_transport ;;
  rust-curated-locks) run_rust_curated_locks ;;
  rust-compile) run_rust_compile ;;
  transport) run_transport ;;
  edge) run_edge_family ;;
  kind-tools) run_kind_tools ;;
  release) run_release ;;
  deploy) run_deploy ;;
  workspace-agents) scripts/ci/verify/workspace-agents.sh ;;
  security) run_security ;;
  *)
    echo "usage: run-product-verification.sh standard|tooling|tooling-parts|policy|policy-parts|policy-core|policy-repo-rules|policy-ci-script-tests|policy-shell|contracts|go-support|web|docs|dashboard-image|ios|sdk-go|sdk-ts|sdk-python|confidential-script-tests|dev-smoke-script-tests|rust|rust-transport|rust-curated-locks|rust-compile|transport|edge|kind-tools|release|deploy|workspace-agents|security" >&2
    exit 2
    ;;
esac
