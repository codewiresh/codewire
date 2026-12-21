#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
usage: build-runtime-cw.sh --target TARGET --version VERSION --rust-std FILE --rust-std FILE
                           --protoc-zip FILE --zig FILE --output DIR [--jobs N]
                           [--cargo-cache DIR] [--zigbuild-tools DIR]
                           [--sccache FILE] [--sccache-dir DIR]
                           [--job-container CONTAINER]

Builds a sealed cw runtime, DIR/cw-runtime.lock.json and DIR/runtime.pack, for
the local VM runtime of one host architecture (#2733): TARGET is
x86_64-unknown-linux-musl (Linux hosts) or aarch64-unknown-linux-musl (Apple
silicon Macs). scripts/dev/build-native-managed-agent.py builds the static cw
inside the pinned Rust image from
scripts/ci/release/local-runtime-sources.json, cross-compiled and linked by
the pinned zig and cargo-zigbuild as release delivery builds its Linux cws;
then scripts/dev/cw-runtime-image.py builds its image and packs it. No host
toolchain is changed: the container installs both musl standard libraries
from their pinned tarballs, offline, protoc from its pinned zip and zig from
its pinned tarball, and installs exactly the pinned cargo-zigbuild with
`cargo install --locked`.

The cw is built from this checkout's HEAD with the explicit VERSION and no
CODEWIRE_LOCAL_RUNTIME: a blob the runtime document pins must never hold the
cw that embeds that document (crates/codewire-cli-bin/build.rs).
scripts/dev/linux-local-runtime.py check-cw-runtime then checks the pack: a
static TARGET ELF whose build record names TARGET and HEAD, embedding no
local runtime document.

The build runs as the caller's uid with this checkout (and its Git directory)
and the inputs mounted read-only; --job-container is as for
build-runtime-kernel.sh. DIR must not exist; its parent must, and must not be
a source input of this checkout (git-ignored when inside it).
EOF
}

die() {
  echo "build-runtime-cw: $*" >&2
  exit 1
}

target="" version="" protoc_zip="" zig="" output="" jobs=4 job_container=""
cargo_cache="" zigbuild_tools="" sccache_tarball="" sccache_dir=""
rust_std=()
while [ $# -gt 0 ]; do
  case "$1" in
    --target) target="${2:-}"; shift 2 ;;
    --version) version="${2:-}"; shift 2 ;;
    --rust-std) rust_std+=("${2:-}"); shift 2 ;;
    --protoc-zip) protoc_zip="${2:-}"; shift 2 ;;
    --zig) zig="${2:-}"; shift 2 ;;
    --output) output="${2:-}"; shift 2 ;;
    --jobs) jobs="${2:-}"; shift 2 ;;
    --cargo-cache) cargo_cache="${2:-}"; shift 2 ;;
    --zigbuild-tools) zigbuild_tools="${2:-}"; shift 2 ;;
    --sccache) sccache_tarball="${2:-}"; shift 2 ;;
    --sccache-dir) sccache_dir="${2:-}"; shift 2 ;;
    --job-container) job_container="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
case "$target" in
  aarch64-unknown-linux-musl|x86_64-unknown-linux-musl) ;;
  *) die "--target must be aarch64-unknown-linux-musl or x86_64-unknown-linux-musl" ;;
esac
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "--version must be vMAJOR.MINOR.PATCH"
[[ "$jobs" =~ ^([1-9]|1[0-6])$ ]] || die "--jobs must be 1 to 16"
absolute_file() {
  case "$2" in /*) ;; *) die "--$1 must be an absolute path" ;; esac
  [ "$1" = output ] || { [ -f "$2" ] && [ ! -L "$2" ]; } || die "--$1 is not a regular file"
}
absolute_dir() {
  case "$2" in /*) ;; *) die "--$1 must be an absolute path" ;; esac
  [ -d "$2" ] && [ ! -L "$2" ] || die "--$1 is not a regular directory"
}
for name in protoc_zip zig output; do
  absolute_file "${name//_/-}" "${!name}"
done
for file in ${rust_std[@]+"${rust_std[@]}"}; do
  absolute_file rust-std "$file"
done
if [ -n "$cargo_cache" ]; then
  absolute_dir cargo-cache "$cargo_cache"
fi
if [ -n "$zigbuild_tools" ]; then
  absolute_dir zigbuild-tools "$zigbuild_tools"
  [ -x "$zigbuild_tools/bin/cargo-zigbuild" ] && [ ! -L "$zigbuild_tools/bin/cargo-zigbuild" ] ||
    die "--zigbuild-tools does not contain bin/cargo-zigbuild"
fi
if [ -n "$sccache_tarball" ]; then
  absolute_file sccache "$sccache_tarball"
fi
if [ -n "$sccache_dir" ]; then
  absolute_dir sccache-dir "$sccache_dir"
fi
[ ! -e "$output" ] || die "output already exists"
parent="$(dirname "$output")"
[ -d "$parent" ] || die "output parent does not exist"
parent="$(cd "$parent" && pwd -P)"
output="$parent/$(basename "$output")"

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
git_common="$(cd "$repo" && cd "$(git rev-parse --git-common-dir)" && pwd -P)"
revision="$(git -C "$repo" rev-parse HEAD)"
# The source digest covers untracked files of its patterns, so the build's
# scratch (Cargo sources, target directory) must not count as source.
case "$parent/" in
  "$repo"/*) git -C "$repo" check-ignore -q "$parent/" ||
               die "the output parent is inside the checkout and not git-ignored, so the build would change its source" ;;
esac
pins="$repo/scripts/ci/release/local-runtime-sources.json"
pin() {
  python3 -c 'import json, sys
value = json.load(open(sys.argv[1]))
for key in sys.argv[2:]:
    value = value[key]
print(value)' "$pins" "$@"
}
# Each rust-std tarball is the pinned one of exactly one target; every pinned
# target is given.
targets="$(python3 -c 'import json, sys; print(" ".join(sorted(json.load(open(sys.argv[1]))["guest_root_builder"]["rust_std"])))' "$pins")"
members=""
for each in $targets; do
  found=""
  for file in ${rust_std[@]+"${rust_std[@]}"}; do
    [ "$(sha256sum "$file" | cut -c1-64)" = "$(pin guest_root_builder rust_std "$each" sha256)" ] && found="$file"
  done
  [ -n "$found" ] || die "no --rust-std is the pinned $each tarball"
  # The tarball's top directory is its pinned file name without the suffix.
  archive="$(basename "$(pin guest_root_builder rust_std "$each" url)" .tar.xz)"
  members="$members $found=$archive/rust-std-$each/lib/rustlib/$each"
done
[ "${#rust_std[@]}" = "$(wc -w <<<"$targets")" ] || die "give exactly one --rust-std per pinned target"
[ "$(sha256sum "$protoc_zip" | cut -c1-64)" = "$(pin guest_root_builder protoc sha256)" ] ||
  die "the protoc zip differs from its pin"
[ "$(sha256sum "$zig" | cut -c1-64)" = "$(pin cw_runtime_builder zig sha256)" ] ||
  die "the zig tarball differs from its pin"
sccache_version=""
if [ -n "$sccache_tarball" ]; then
  [ "$(sha256sum "$sccache_tarball" | cut -c1-64)" = "$(pin cw_runtime_builder sccache sha256)" ] ||
    die "the sccache tarball differs from its pin"
  sccache_version="$(pin cw_runtime_builder sccache version)"
fi
image="$(pin guest_root_builder image)"
zigbuild="$(pin cw_runtime_builder cargo_zigbuild)"
uid="$(id -u)" gid="$(id -g)"

# Seed only compact Cargo cache directories so per-container scratch never
# duplicates unpacked registry/src or git/checkouts trees (#7308). Hardlink on
# the same filesystem (falling back to copy) so concurrent builds do not
# multiply registry/cache and git/db bytes on bounded CI volumes.
seed_cargo_home_cache() {
  local src="$1" dst="$2" subdir parent_dir src_dev dst_dev same_fs=0
  mkdir -p "$dst"
  src_dev="$(stat -c '%d' "$src" 2>/dev/null || true)"
  dst_dev="$(stat -c '%d' "$dst" 2>/dev/null || true)"
  if [ -n "$src_dev" ] && [ "$src_dev" = "$dst_dev" ]; then
    same_fs=1
  fi
  for subdir in registry/cache registry/index git/db; do
    parent_dir="$(dirname "$subdir")"
    [ ! -L "$src/$parent_dir" ] || continue
    if [ -d "$src/$subdir" ] && [ ! -L "$src/$subdir" ]; then
      mkdir -p "$dst/$parent_dir"
      if [ "$same_fs" -eq 1 ]; then
        cp -al "$src/$subdir" "$dst/$subdir" 2>/dev/null || {
          rm -rf "${dst:?}/$subdir"
          cp -a "$src/$subdir" "$dst/$subdir"
        }
      else
        cp -a "$src/$subdir" "$dst/$subdir"
      fi
    fi
  done
}

# Remove orphaned scratch directories left by killed runs, skipping any owned
# by a still-running process on this host (#7308).
sweep_orphaned_scratch_dirs() {
  local dir="$1" host entry owner_host owner_pid swept=0
  host="$(hostname 2>/dev/null || uname -n)"
  for entry in "$dir"/.guest-root.* "$dir"/.cw-runtime.*; do
    [ -d "$entry" ] && [ ! -L "$entry" ] || continue
    if [ -f "$entry/.pid" ] && [ ! -L "$entry/.pid" ]; then
      IFS=: read -r owner_host owner_pid <"$entry/.pid" || true
      if [ "$owner_host" = "$host" ] && [[ "$owner_pid" =~ ^[0-9]+$ ]] && kill -0 "$owner_pid" 2>/dev/null; then
        continue
      fi
    fi
    chmod -R u+w "$entry" 2>/dev/null || true
    rm -rf "$entry"
    swept=$((swept + 1))
  done
  [ "$swept" -eq 0 ] || echo "build-runtime-cw: swept $swept orphaned scratch dir(s) in $dir"
}

log_disk_usage() {
  local phase="$1"
  echo "build-runtime-cw ($phase): df -h $parent"
  df -h "$parent" 2>/dev/null || true
  echo "build-runtime-cw ($phase): df -i $parent"
  df -i "$parent" 2>/dev/null || true
}

# The build's scratch (Cargo home, tools, target directory, image) sits beside
# the output, on the job's workspace in CI.
sweep_orphaned_scratch_dirs "$parent"
log_disk_usage start
scratch="$(mktemp -d "$parent/.cw-runtime.XXXXXX")"
printf '%s:%s\n' "$(hostname 2>/dev/null || uname -n)" "$$" >"$scratch/.pid"
cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    log_disk_usage failure
  fi
  if [ -f "$scratch/sccache-r2.aws" ] && [ ! -L "$scratch/sccache-r2.aws" ]; then
    shred -u -- "$scratch/sccache-r2.aws" 2>/dev/null || rm -f -- "$scratch/sccache-r2.aws"
  fi
  chmod -R u+w "$scratch" 2>/dev/null || true
  rm -rf "$scratch"
  log_disk_usage end
}
trap cleanup EXIT
if [ -n "$cargo_cache" ]; then
  seed_cargo_home_cache "$cargo_cache" "$scratch/cargo-home"
fi
sccache_r2_active=0
sccache_local_active=0
if [ -n "$sccache_tarball" ] && [ "${CODEWIRE_SCCACHE_MODE:-disabled}" = r2 ]; then
  if [ -n "${SCCACHE_BUCKET:-}" ] && [[ "${SCCACHE_ENDPOINT:-}" == https://* ]] \
      && [ -n "${CODEWIRE_SCCACHE_PREFIX:-}" ] \
      && [ -n "${CODEWIRE_SCCACHE_CREDENTIALS_FILE:-}" ] \
      && [ -f "$CODEWIRE_SCCACHE_CREDENTIALS_FILE" ] \
      && [ ! -L "$CODEWIRE_SCCACHE_CREDENTIALS_FILE" ] \
      && [ -s "$CODEWIRE_SCCACHE_CREDENTIALS_FILE" ]; then
    install -m 0600 "$CODEWIRE_SCCACHE_CREDENTIALS_FILE" "$scratch/sccache-r2.aws"
    sccache_r2_active=1
  else
    echo "build-runtime-cw: warning: R2 sccache inputs incomplete; compiling without sccache" >&2
  fi
elif [ -n "$sccache_tarball" ] && [ "${CODEWIRE_SCCACHE_MODE:-disabled}" = local ]; then
  if [ -n "$sccache_dir" ] && [ -w "$sccache_dir" ]; then
    sccache_local_active=1
  else
    echo "build-runtime-cw: warning: local sccache directory missing or not writable; compiling without sccache" >&2
  fi
fi

# Everything inside runs from this one script; the host passes values only.
# shellcheck disable=SC2016 # expanded inside the container
inner='
set -euo pipefail
sysroot="$(rustc --print sysroot)"
# Root-owned files stay in the container, never in the shared scratch.
mkdir -p /tmp/rust-std-extract
for entry in $MEMBERS; do
  tar -xJf "${entry%%=*}" -C /tmp/rust-std-extract "${entry#*=}"
  cp -R "/tmp/rust-std-extract/${entry#*=}" "$sysroot/lib/rustlib/"
  rm -rf /tmp/rust-std-extract/*
done
rmdir /tmp/rust-std-extract
mkdir /opt/protoc /opt/zig
unzip -q "$PROTOC_ZIP" -d /opt/protoc
tar -xJf "$ZIG" -C /opt/zig --strip-components=1
if [ "${SCCACHE_R2_ACTIVE:-0}" = 1 ] || [ "${SCCACHE_LOCAL_ACTIVE:-0}" = 1 ]; then
  mkdir -p /tmp/sccache-extract
  tar -xzf "$SCCACHE_TARBALL" -C /tmp/sccache-extract
  install -m 0755 "/tmp/sccache-extract/sccache-v${SCCACHE_VERSION}-x86_64-unknown-linux-musl/sccache" /usr/local/bin/sccache
  rm -rf /tmp/sccache-extract
  test "$(/usr/local/bin/sccache --version)" = "sccache $SCCACHE_VERSION"
fi
groupadd -g "$BUILD_GID" builder 2>/dev/null || true
# A CI job runs as root, which the image already has.
getent passwd "$BUILD_UID" >/dev/null || useradd -u "$BUILD_UID" -g "$BUILD_GID" -M -d /nonexistent builder
# Use fixed, non-symlink container paths for Cargo home, target dir,
# cargo-zigbuild, and zigbuild HOME so sccache Rust and C/C++ keys stay stable
# across runs instead of embedding randomized host mktemp scratch names (#7909).
work_root=/tmp/cw-runtime-work
mkdir -p "$work_root/cargo-home" "$work_root/target" "$work_root/home" "$work_root/tools/bin" "$work_root/sccache"
if [ -n "${CARGO_CACHE_SEEDED:-}" ]; then
  for subdir in registry/cache registry/index git/db; do
    if [ -d "$SCRATCH/cargo-home/$subdir" ] && [ ! -L "$SCRATCH/cargo-home/$subdir" ]; then
      mkdir -p "$work_root/cargo-home/$(dirname "$subdir")"
      cp -a "$SCRATCH/cargo-home/$subdir" "$work_root/cargo-home/$subdir"
    fi
  done
fi
if [ -n "${ZIGBUILD_TOOLS:-}" ]; then
  # Copy (never symlink) cargo-zigbuild to the fixed container path:
  # cargo-zigbuild hashes std::env::current_exe() (/proc/self/exe) into its
  # generated zigcc wrapper directory and script, which Cargo forwards in
  # CARGO_TARGET_*_LINKER and CC_* (both hashed by sccache).
  install -m 0755 "$ZIGBUILD_TOOLS/bin/cargo-zigbuild" "$work_root/tools/bin/cargo-zigbuild"
fi
chown -R "$BUILD_UID:$BUILD_GID" "$work_root"
tools_path="$work_root/tools/bin"
exec setpriv --reuid="$BUILD_UID" --regid="$BUILD_GID" --init-groups \
  env HOME="$work_root/home" CARGO_HOME="$work_root/cargo-home" WORK_ROOT="$work_root" \
  PATH="/opt/zig:$tools_path:/opt/protoc/bin:$sysroot/bin:/usr/bin:/bin" SYSROOT="$sysroot" \
  bash -c "
set -euo pipefail
if [ -n \"\${ZIGBUILD_TOOLS:-}\" ]; then
  actual_zigbuild=\"\$(\"\$WORK_ROOT/tools/bin/cargo-zigbuild\" --version)\"
  [ \"\$actual_zigbuild\" = \"cargo-zigbuild \$ZIGBUILD\" ] || {
    echo \"build-runtime-cw: --zigbuild-tools reports \$actual_zigbuild, expected cargo-zigbuild \$ZIGBUILD\" >&2
    exit 1
  }
else
  cargo install --locked --quiet --jobs \"\$JOBS\" cargo-zigbuild --version \"\$ZIGBUILD\" --root \"\$WORK_ROOT/tools\"
fi
if [ -z \"\${CARGO_CACHE_SEEDED:-}\" ]; then
  cargo fetch --locked --manifest-path \"\$REPO/Cargo.toml\"
fi
sccache_started=0
if [ \"\${SCCACHE_R2_ACTIVE:-0}\" = 1 ]; then
  printf \"server_startup_timeout_ms = 60000\n\" > /tmp/codewire-sccache.conf
  export SCCACHE_CONF=/tmp/codewire-sccache.conf
  export SCCACHE_DIR=\"\$WORK_ROOT/sccache\"
  export SCCACHE_CACHE_SIZE=30G
  export SCCACHE_SERVER_UDS=/tmp/codewire-sccache.sock
  export SCCACHE_BASEDIRS=\"\$REPO\"
  export SCCACHE_DIRECT=false
  export SCCACHE_REGION=auto
  export SCCACHE_S3_USE_SSL=true
  export SCCACHE_S3_KEY_PREFIX=\"\$CODEWIRE_SCCACHE_PREFIX\"
  export SCCACHE_MULTILEVEL_CHAIN=disk,s3
  export SCCACHE_MULTILEVEL_WRITE_ERROR_POLICY=ignore
  export SCCACHE_IGNORE_SERVER_IO_ERROR=1
  export AWS_SHARED_CREDENTIALS_FILE=\"\$SCRATCH/sccache-r2.aws\"
  export AWS_PROFILE=default
  export AWS_EC2_METADATA_DISABLED=true
  if /usr/local/bin/sccache --zero-stats >/dev/null; then
    sccache_started=1
    export RUSTC_WRAPPER=/usr/local/bin/sccache
  else
    echo \"build-runtime-cw: warning: sccache did not start with R2; compiling without it\" >&2
    /usr/local/bin/sccache --stop-server >/dev/null 2>&1 || true
  fi
elif [ \"\${SCCACHE_LOCAL_ACTIVE:-0}\" = 1 ]; then
  # Strictly local disk-only sccache: never allow ambient S3/R2 cache
  # variables to reach a remote cache (#7909).
  unset SCCACHE_BUCKET SCCACHE_ENDPOINT SCCACHE_REGION SCCACHE_S3_USE_SSL
  unset SCCACHE_S3_KEY_PREFIX SCCACHE_MULTILEVEL_CHAIN SCCACHE_MULTILEVEL_WRITE_ERROR_POLICY
  unset AWS_SHARED_CREDENTIALS_FILE AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
  export AWS_EC2_METADATA_DISABLED=true
  printf \"server_startup_timeout_ms = 60000\n\" > /tmp/codewire-sccache.conf
  export SCCACHE_CONF=/tmp/codewire-sccache.conf
  export SCCACHE_DIR=\"\$SCCACHE_LOCAL_DIR\"
  export SCCACHE_CACHE_SIZE=\"\${SCCACHE_CACHE_SIZE:-20G}\"
  export SCCACHE_SERVER_UDS=/tmp/codewire-sccache.sock
  export SCCACHE_BASEDIRS=\"\$REPO\"
  export SCCACHE_DIRECT=false
  export SCCACHE_IGNORE_SERVER_IO_ERROR=1
  if /usr/local/bin/sccache --zero-stats >/dev/null; then
    sccache_started=1
    export RUSTC_WRAPPER=/usr/local/bin/sccache
  else
    echo \"build-runtime-cw: warning: sccache did not start with local disk cache; compiling without it\" >&2
    /usr/local/bin/sccache --stop-server >/dev/null 2>&1 || true
  fi
fi
rc=0
python3 \"\$REPO/scripts/dev/build-native-managed-agent.py\" --target \"\$TARGET\" --version \"\$VERSION\" \
  --rust-tools \"\$SYSROOT/bin\" --protoc /opt/protoc/bin/protoc --output \"\$SCRATCH/build\" \
  --target-dir \"\$WORK_ROOT/target\" --cargo-cache \"\$WORK_ROOT/cargo-home\" --jobs \"\$JOBS\" || rc=\$?
if [ \"\$sccache_started\" = 1 ]; then
  /usr/local/bin/sccache --show-stats 2>/dev/null || true
  /usr/local/bin/sccache --stop-server >/dev/null 2>&1 || true
fi
exit \"\$rc\"
"
'
# shellcheck source=scripts/ci/release/runtime-container.sh
. "$repo/scripts/ci/release/runtime-container.sh"
ro_mounts=("$repo" "$git_common" "${rust_std[@]}" "$protoc_zip" "$zig")
[ -z "$zigbuild_tools" ] || ro_mounts+=("$zigbuild_tools")
[ -z "$sccache_tarball" ] || ro_mounts+=("$sccache_tarball")
rw_mounts=("$parent")
[ "$sccache_local_active" -ne 1 ] || rw_mounts+=("$sccache_dir")
runtime_container_mounts "$job_container" "${ro_mounts[@]}" -- "${rw_mounts[@]}" ||
  die "the build's paths cannot be mounted"
# shellcheck source=scripts/dev/cpu-slice.sh
. "$repo/scripts/dev/cpu-slice.sh"
cpu_slice_docker_args
started="$(date +%s)"
sccache_docker_env=()
if [ "$sccache_r2_active" -eq 1 ]; then
  sccache_docker_env=(
    -e SCCACHE_R2_ACTIVE=1
    -e SCCACHE_TARBALL="$sccache_tarball"
    -e SCCACHE_VERSION="$sccache_version"
    -e SCCACHE_BUCKET
    -e SCCACHE_ENDPOINT
    -e CODEWIRE_SCCACHE_PREFIX
  )
elif [ "$sccache_local_active" -eq 1 ]; then
  sccache_docker_env=(
    -e SCCACHE_LOCAL_ACTIVE=1
    -e SCCACHE_TARBALL="$sccache_tarball"
    -e SCCACHE_VERSION="$sccache_version"
    -e SCCACHE_LOCAL_DIR="$sccache_dir"
    -e SCCACHE_CACHE_SIZE="${SCCACHE_CACHE_SIZE:-20G}"
  )
fi
# The job's bounded cargo network settings (cli-release.yaml), when set,
# reach the dependency fetches too (#2691).
docker run --rm --init ${CPU_SLICE_DOCKER_ARGS[@]+"${CPU_SLICE_DOCKER_ARGS[@]}"} "${RUNTIME_MOUNTS[@]}" \
  -e BUILD_UID="$uid" -e BUILD_GID="$gid" -e REPO="$repo" -e SCRATCH="$scratch" \
  -e MEMBERS="$members" -e PROTOC_ZIP="$protoc_zip" -e ZIG="$zig" -e ZIGBUILD="$zigbuild" \
  -e CARGO_CACHE_SEEDED="${cargo_cache:+1}" -e ZIGBUILD_TOOLS="$zigbuild_tools" \
  -e TARGET="$target" -e VERSION="$version" -e JOBS="$jobs" \
  -e CARGO_HTTP_TIMEOUT -e CARGO_NET_RETRY \
  ${sccache_docker_env[@]+"${sccache_docker_env[@]}"} \
  "$image" bash -c "$inner" || {
  if [ -f "$scratch/sccache-r2.aws" ] && [ ! -L "$scratch/sccache-r2.aws" ]; then
    shred -u -- "$scratch/sccache-r2.aws" 2>/dev/null || rm -f -- "$scratch/sccache-r2.aws"
  fi
  # The scratch goes with this script; keep the compiler's last words.
  tail -n 60 "$scratch/build/build.log" >&2 2>/dev/null || true
  die "the $target cw build failed"
}
if [ -f "$scratch/sccache-r2.aws" ] && [ ! -L "$scratch/sccache-r2.aws" ]; then
  shred -u -- "$scratch/sccache-r2.aws" 2>/dev/null || rm -f -- "$scratch/sccache-r2.aws"
fi

# Reclaim this arch's Rust target/, Zig cache ($scratch/build/home), and
# unpacked Cargo scratch immediately after the admitted cw binary is extracted
# into $scratch/build (#7308).
chmod -R u+w "${scratch:?}/target" "${scratch:?}/cargo-home" "${scratch:?}/tools" "${scratch:?}/home" "${scratch:?}/build/home" "${scratch:?}/sccache" 2>/dev/null || true
rm -rf "${scratch:?}/target" "${scratch:?}/cargo-home" "${scratch:?}/tools" "${scratch:?}/home" "${scratch:?}/build/home" "${scratch:?}/sccache"

# The image and its pack, from exactly the admitted bytes; then the release
# checks of the result.
python3 "$repo/scripts/dev/cw-runtime-image.py" build --artifact "$scratch/build/managed-agent-cw.json" \
  --output "$scratch/image" >/dev/null || die "the cw image could not be built"
index="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["index_sha256"])' "$scratch/image/image.json")"
python3 "$repo/scripts/dev/cw-runtime-image.py" pack --image "$scratch/image/cw.oci.tar" --index-sha256 "$index" \
  --output "$scratch/runtime" >/dev/null || die "the cw runtime could not be packed"
python3 "$repo/scripts/dev/linux-local-runtime.py" check-cw-runtime --dir "$scratch/runtime" --target "$target" \
  --source-revision "$revision" || die "the cw runtime does not pass its release checks"
mkdir -m 0700 "$output"
cp "$scratch/runtime/cw-runtime.lock.json" "$scratch/runtime/runtime.pack" "$output/"
echo "build-runtime-cw: $target built in $(( $(date +%s) - started ))s" \
  "pack sha256=$(sha256sum "$output/runtime.pack" | cut -c1-64)"
