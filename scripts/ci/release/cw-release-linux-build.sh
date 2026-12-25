#!/usr/bin/env bash
# Runs inside cw-release-linux.Dockerfile on the trusted BuildKit builder
# (#3119): one Linux cw, built by the unchanged package-cw-release.sh exactly as
# the in-job build runs it, from the selected commit (.git included). Writes
# cw-<version>-<target>, its .sha256 line and the .admitted line
# package-cw-release.sh printed for it; build-cw-linux.sh verifies all three.
# CW_RELEASE_SRC, CW_RELEASE_SCRIPTS and CW_RELEASE_OUT default to the
# Dockerfile's /src, /workflow/scripts and /out; the test sets them.
set -euo pipefail

die() {
  echo "cw-release-linux-build: $*" >&2
  exit 1
}

src="${CW_RELEASE_SRC:-/src}"
scripts="${CW_RELEASE_SCRIPTS:-/workflow/scripts}"
out="${CW_RELEASE_OUT:-/out}"
target="${CW_RELEASE_TARGET:?}"
version="${CW_RELEASE_VERSION:?}"
case "$target" in
  x86_64-unknown-linux-musl|aarch64-unknown-linux-gnu) ;;
  *) die "unexpected target: $target" ;;
esac

# The runtime document every release cw embeds, when the run packed one.
case "${CW_RELEASE_HAS_RUNTIME:-}" in
  1) export CW_RELEASE_LOCAL_RUNTIME_DIR="${CW_RELEASE_RUNTIME:-/local-runtime}" ;;
  0) unset CW_RELEASE_LOCAL_RUNTIME_DIR ;;
  *) die "CW_RELEASE_HAS_RUNTIME must be exactly 0 or 1" ;;
esac
# Empty means the checkout's HEAD, as package-cw-release.sh defaults.
[ -n "${CW_RELEASE_SOURCE_SHA:-}" ] || unset CW_RELEASE_SOURCE_SHA
[ -n "${CW_RELEASE_TAG_OBJECT_SHA:-}" ] || unset CW_RELEASE_TAG_OBJECT_SHA
[ -n "${CARGO_BUILD_JOBS:-}" ] || unset CARGO_BUILD_JOBS
# Bound ThinLTO codegen units per target to match each builder's RAM budget:
# - aarch64-unknown-linux-gnu runs alone on the 32 GiB arm64 builder (16 units).
# - x86_64-unknown-linux-musl shares the 20 GiB x86_64 builder; 16 units with
#   8 Cargo jobs OOM-killed codewire-cli-bin (signal 9) during ThinLTO linking
#   (cli-release runs 136019 and 136188). 4 units (paired with 4 Cargo jobs in
#   build-cw-linux.sh) cuts ThinLTO IR duplication and peak RSS comfortably
#   under the 20 GiB cap without disabling thin LTO.
case "$target" in
  x86_64-unknown-linux-musl) default_codegen_units=4 ;;
  aarch64-unknown-linux-gnu) default_codegen_units=16 ;;
esac
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-$default_codegen_units}"

# warm: the builder's per-target Cargo target directory, kept between main
# builds, plus local disk sccache and Zig caches (so mtime touches below never
# force unchanged workspace crates to recompile from scratch, #7909).
# cold: a fresh target directory inside this step, discarded with it, with
# compiler caching disabled.
sccache_active=0
case "${CW_RELEASE_TARGET_CACHE:-}" in
  warm)
    export CARGO_TARGET_DIR="${CW_RELEASE_WARM_TARGET:-/cargo-target}"
    if [ -x /usr/local/bin/sccache ] && [ -d /var/cache/sccache ] && [ -w /var/cache/sccache ]; then
      # Strictly local disk-only sccache on the protected BuildKit builder:
      # never allow ambient S3/R2 cache variables to reach a remote cache.
      unset SCCACHE_BUCKET SCCACHE_ENDPOINT SCCACHE_REGION SCCACHE_S3_USE_SSL
      unset SCCACHE_S3_KEY_PREFIX SCCACHE_MULTILEVEL_CHAIN
      unset AWS_SHARED_CREDENTIALS_FILE AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
      export AWS_EC2_METADATA_DISABLED=true
      export RUSTC_WRAPPER=/usr/local/bin/sccache
      export SCCACHE_DIR=/var/cache/sccache
      export SCCACHE_CACHE_SIZE="${SCCACHE_CACHE_SIZE:-30G}"
      export SCCACHE_SERVER_UDS=/tmp/codewire-sccache.sock
      export SCCACHE_BASEDIRS="$src"
      export SCCACHE_DIRECT=false
      export SCCACHE_IGNORE_SERVER_IO_ERROR=1
      export CARGO_INCREMENTAL=0
      sccache_active=1
    fi
    if [ -d /var/cache/zig ] && [ -w /var/cache/zig ]; then
      export ZIG_GLOBAL_CACHE_DIR=/var/cache/zig
    fi
    ;;
  cold)
    CARGO_TARGET_DIR="$(mktemp -d)/cw-release-target"
    export CARGO_TARGET_DIR
    unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
    ;;
  *) die "CW_RELEASE_TARGET_CACHE must be warm or cold" ;;
esac

cd "$src"
# The source keeps the clone's modification times, which can be older than
# what another commit compiled into the warm target directory since (or skewed
# against the builder's clock). Cargo would then reuse that commit's workspace
# crates under this commit's build record. Every source file is newer than
# anything in the target directory once touched here, inside the locked step:
# the workspace always rebuilds, and the lockfile-pinned dependencies stay warm.
find "$src" -path "$src/.git" -prune -o -exec touch -h {} +

log="$(mktemp)"
CW_RELEASE_BUILD_CMD='cargo zigbuild' CW_RELEASE_TARGETS="$target" \
  "$scripts/ci/release/package-cw-release.sh" "$version" | tee "$log"
if [ "$sccache_active" -eq 1 ]; then
  /usr/local/bin/sccache --show-stats 2>/dev/null || true
fi
admitted="$(grep -E "^cw-release: admitted target=$target version=$version " "$log")" ||
  die "package-cw-release.sh reported no admission for $target $version"
[ "$(printf '%s\n' "$admitted" | wc -l)" -eq 1 ] || die "more than one admission for $target"

name="cw-$version-$target"
mkdir "$out"
cp "dist/cw-release/$name" "$out/$name"
(cd "$out" && sha256sum "$name" > "$name.sha256")
printf '%s\n' "$admitted" > "$out/$name.admitted"
