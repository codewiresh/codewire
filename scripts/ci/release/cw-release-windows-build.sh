#!/usr/bin/env bash
# Runs inside cw-release-windows.Dockerfile on the trusted BuildKit builder
# (#6797): one Windows x86_64 cw.exe, compiled with cargo-zigbuild from the
# selected commit (.git included) and admitted by cw_windows_package.py. Writes
# cw-<version>-<target>.exe, its .sha256 line and its .admitted line;
# build-cw-windows.sh verifies all three.
# CW_RELEASE_SRC, CW_RELEASE_SCRIPTS and CW_RELEASE_OUT default to the
# Dockerfile's /src, /workflow/scripts and /out; tests set them.
set -euo pipefail

die() {
  echo "cw-release-windows-build: $*" >&2
  exit 1
}

# Compilation runs in a job/builder without signing or publication capability.
for name in CW_RELEASE_GPG_PRIVATE_KEY CW_RELEASE_GPG_PASSPHRASE \
  AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY GH_MIRROR_TOKEN_FILE; do
  [ -z "${!name:-}" ] || die "$name must not reach release compilation"
done

src="${CW_RELEASE_SRC:-/src}"
scripts="${CW_RELEASE_SCRIPTS:-/workflow/scripts}"
out="${CW_RELEASE_OUT:-/out}"
target="${CW_RELEASE_TARGET:?}"
version="${CW_RELEASE_VERSION:?}"
case "$target" in
  x86_64-pc-windows-gnu) ;;
  *) die "unexpected target: $target" ;;
esac
case "$version" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) die "version must look like vX.Y.Z, got: $version" ;;
esac

# Empty means the checkout's HEAD.
[ -n "${CW_RELEASE_SOURCE_SHA:-}" ] || unset CW_RELEASE_SOURCE_SHA
[ -n "${CARGO_BUILD_JOBS:-}" ] || unset CARGO_BUILD_JOBS

# warm: the builder's per-target Cargo target directory, kept between main
# builds. cold: a fresh one inside this step, discarded with it.
case "${CW_RELEASE_TARGET_CACHE:-}" in
  warm) export CARGO_TARGET_DIR="${CW_RELEASE_WARM_TARGET:-/cargo-target}" ;;
  cold) CARGO_TARGET_DIR="$(mktemp -d)/cw-release-target"; export CARGO_TARGET_DIR ;;
  *) die "CW_RELEASE_TARGET_CACHE must be warm or cold" ;;
esac

profile="${CW_RELEASE_PROFILE:-release}"
case "$profile" in
  dev)
    profile_dir="debug"
    profile_flag=()
    ;;
  release)
    profile_dir="release"
    profile_flag=(--release)
    ;;
  *)
    profile_dir="$profile"
    profile_flag=(--profile "$profile")
    ;;
esac

cd "$src"
source_sha="${CW_RELEASE_SOURCE_SHA:-$(git rev-parse HEAD)}"
[ "$(git rev-parse HEAD)" = "$source_sha" ] || die "checkout is not the selected source revision $source_sha"

# The source keeps the clone's modification times, which can be older than
# what another commit compiled into the warm target directory since (or skewed
# against the builder's clock). Every source file is newer than anything in the
# target directory once touched here, inside the locked step: the workspace
# always rebuilds, and lockfile-pinned dependencies stay warm.
find "$src" -path "$src/.git" -prune -o -exec touch -h {} +

source_digest_before="$(python3 -B "$scripts/ci/release/cw_release.py" source-digest --source-root .)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
build_cmd="${CW_RELEASE_BUILD_CMD:-cargo zigbuild}"
# shellcheck disable=SC2206
cmd=($build_cmd)

echo "building cw.exe $version for $target"
# BuildKit's OCI worker starts RUN steps with RLIMIT_NOFILE soft=1024
# (hard=524288). ThinLTO passes >1,100 .rcgu.o objects to zig's COFF linker,
# which unlike ELF ld.lld does not raise its own soft limit and fails with
# ProcessFdQuotaExceeded.
hard_nofile="$(ulimit -Hn)"
soft_nofile="$(ulimit -Sn)"
if [ "$soft_nofile" != unlimited ]; then
  target_nofile=65536
  if [ "$hard_nofile" != unlimited ] && [ "$hard_nofile" -lt "$target_nofile" ]; then
    target_nofile="$hard_nofile"
  fi
  if [ "$soft_nofile" -lt "$target_nofile" ]; then
    ulimit -Sn "$target_nofile"
  fi
fi
# aws-lc-sys's NO_ASM forces CMakeBuilder and panics when OPT_LEVEL != 0;
# PREBUILT_NASM links precompiled .obj blobs. Unset both so CcBuilder compiles
# C with zig cc and assembles Windows x86-64 .asm sources with pinned nasm.
env -u CODEWIRE_LOCAL_RUNTIME \
  -u AWS_LC_SYS_NO_ASM \
  -u AWS_LC_SYS_PREBUILT_NASM \
  CODEWIRE_VERSION="$version" \
  CODEWIRE_SOURCE_REVISION="$source_sha" \
  CODEWIRE_SOURCE_TREE_SHA256="$source_digest_before" \
  "${cmd[@]}" \
  --locked \
  "${profile_flag[@]}" \
  -p codewire-cli-bin \
  --bin cw \
  --target "$target"

binary="$CARGO_TARGET_DIR/$target/$profile_dir/cw.exe"
[ -f "$binary" ] && [ ! -L "$binary" ] || die "expected built executable at $binary"
depinfo="$CARGO_TARGET_DIR/$target/$profile_dir/cw.d"
[ -f "$depinfo" ] || die "expected Cargo dep-info at $depinfo"

admitted="$(python3 -B "$scripts/ci/release/cw_windows_package.py" admit \
  --source-root . \
  --executable "$binary" \
  --depinfo "$depinfo" \
  --target "$target" \
  --version "$version" \
  --source-sha "$source_sha" \
  --source-digest-before "$source_digest_before" \
  --target-dir "$CARGO_TARGET_DIR" \
  --cargo-home "$cargo_home")"
printf '%s\n' "$admitted"
grep -Eq "^cw-windows: admitted target=$target version=$version inputs=[1-9][0-9]* sha256=[0-9a-f]{64}$" <<<"$admitted" ||
  die "cw_windows_package.py reported no admission for $target $version"

name="cw-$version-$target.exe"
mkdir "$out"
cp "$binary" "$out/$name"
chmod 0644 "$out/$name"
(cd "$out" && sha256sum "$name" > "$name.sha256")
printf '%s\n' "$admitted" > "$out/$name.admitted"
