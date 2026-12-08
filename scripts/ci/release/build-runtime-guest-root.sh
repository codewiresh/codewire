#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
usage: build-runtime-guest-root.sh --target TARGET --busybox FILE --runc FILE --rust-std FILE
                                   --rust-std FILE --protoc-zip FILE --output FILE
                                   [--cargo-cache DIR] [--job-container CONTAINER]

Builds one of the local VM runtime's guest roots with
scripts/ci/verify/build-local-vmm-initramfs.sh --verify-root --target TARGET,
inside the pinned Rust image from
scripts/ci/release/local-runtime-sources.json: aarch64-unknown-linux-musl for
macOS hosts (#2539), x86_64-unknown-linux-musl for Linux hosts (#2733). It does
not use the CI runner's sealed toolchain, and no host toolchain is changed: the
container installs the standard libraries of both musl targets the recipe
builds (the guest and the x86_64 archive packer) from their pinned tarballs,
offline, and protoc 35.1 from its pinned zip.

FILE inputs are the target's BusyBox and runc the guest root seals (checked
against their pins here and by the recipe), each pinned rust-std tarball and
the protoc zip (checked here). The build runs as the caller's uid with this checkout and the inputs
mounted read-only; --job-container is as for build-runtime-kernel.sh. FILE's
directory must exist; FILE must not.
EOF
}

die() {
  echo "build-runtime-guest-root: $*" >&2
  exit 1
}

target="" busybox="" runc="" protoc_zip="" output="" job_container="" cargo_cache=""
rust_std=()
while [ $# -gt 0 ]; do
  case "$1" in
    --target) target="${2:-}"; shift 2 ;;
    --busybox) busybox="${2:-}"; shift 2 ;;
    --runc) runc="${2:-}"; shift 2 ;;
    --rust-std) rust_std+=("${2:-}"); shift 2 ;;
    --protoc-zip) protoc_zip="${2:-}"; shift 2 ;;
    --output) output="${2:-}"; shift 2 ;;
    --cargo-cache) cargo_cache="${2:-}"; shift 2 ;;
    --job-container) job_container="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
case "$target" in
  aarch64-unknown-linux-musl|x86_64-unknown-linux-musl) ;;
  *) die "--target must be aarch64-unknown-linux-musl or x86_64-unknown-linux-musl" ;;
esac
absolute_file() {
  case "$2" in /*) ;; *) die "--$1 must be an absolute path" ;; esac
  [ "$1" = output ] || { [ -f "$2" ] && [ ! -L "$2" ]; } || die "--$1 is not a regular file"
}
for name in busybox runc protoc_zip output; do
  absolute_file "${name//_/-}" "${!name}"
done
for file in ${rust_std[@]+"${rust_std[@]}"}; do
  absolute_file rust-std "$file"
done
if [ -n "$cargo_cache" ]; then
  case "$cargo_cache" in /*) ;; *) die "--cargo-cache must be an absolute path" ;; esac
  [ -d "$cargo_cache" ] && [ ! -L "$cargo_cache" ] || die "--cargo-cache is not a regular directory"
fi
[ ! -e "$output" ] || die "output already exists"
parent="$(dirname "$output")"
[ -d "$parent" ] || die "output parent does not exist"

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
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
# Not `target`: that is the guest root's own target, which the pins below read.
for pinned in $targets; do
  found=""
  for file in ${rust_std[@]+"${rust_std[@]}"}; do
    [ "$(sha256sum "$file" | cut -c1-64)" = "$(pin guest_root_builder rust_std "$pinned" sha256)" ] && found="$file"
  done
  [ -n "$found" ] || die "no --rust-std is the pinned $pinned tarball"
  # The tarball's top directory is its pinned file name without the suffix.
  archive="$(basename "$(pin guest_root_builder rust_std "$pinned" url)" .tar.xz)"
  members="$members $found=$archive/rust-std-$pinned/lib/rustlib/$pinned"
done
[ "${#rust_std[@]}" = "$(wc -w <<<"$targets")" ] || die "give exactly one --rust-std per pinned target"
[ "$(sha256sum "$protoc_zip" | cut -c1-64)" = "$(pin guest_root_builder protoc sha256)" ] ||
  die "the protoc zip differs from its pin"
image="$(pin guest_root_builder image)"
busybox_sha256="$(pin initramfs_inputs "$target" busybox member_sha256)"
runc_sha256="$(pin initramfs_inputs "$target" runc sha256)"
[ "$(sha256sum "$busybox" | cut -c1-64)" = "$busybox_sha256" ] || die "BusyBox is not the pinned $target build"
[ "$(sha256sum "$runc" | cut -c1-64)" = "$runc_sha256" ] || die "runc is not the pinned $target build"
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
  [ "$swept" -eq 0 ] || echo "build-runtime-guest-root: swept $swept orphaned scratch dir(s) in $dir"
}

log_disk_usage() {
  local phase="$1"
  echo "build-runtime-guest-root ($phase): df -h $parent"
  df -h "$parent" 2>/dev/null || true
  echo "build-runtime-guest-root ($phase): df -i $parent"
  df -i "$parent" 2>/dev/null || true
}

# The build's scratch (Cargo home, tmp, staging) and output share one writable
# directory beside the output, on the job's workspace in CI.
sweep_orphaned_scratch_dirs "$parent"
log_disk_usage start
scratch="$(mktemp -d "$parent/.guest-root.XXXXXX")"
printf '%s:%s\n' "$(hostname 2>/dev/null || uname -n)" "$$" >"$scratch/.pid"
cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    log_disk_usage failure
  fi
  chmod -R u+w "$scratch" 2>/dev/null || true
  rm -rf "$scratch"
  log_disk_usage end
}
trap cleanup EXIT
if [ -n "$cargo_cache" ]; then
  seed_cargo_home_cache "$cargo_cache" "$scratch/cargo-home"
fi
# The x86_64 recipe runs runc to check its version, and the input is mounted
# read-only: the build gets an executable copy of the same checked bytes.
install -m 0500 "$runc" "$scratch/runc"
[ "$(sha256sum "$scratch/runc" | cut -c1-64)" = "$runc_sha256" ] || die "runc changed while it was staged"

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
mkdir /opt/protoc
unzip -q "$PROTOC_ZIP" -d /opt/protoc
groupadd -g "$BUILD_GID" builder 2>/dev/null || true
# A CI job runs as root, which the image already has.
getent passwd "$BUILD_UID" >/dev/null || useradd -u "$BUILD_UID" -g "$BUILD_GID" -M -d /nonexistent builder
mkdir -p "$SCRATCH/cargo-home" "$SCRATCH/home" "$SCRATCH/tmp"
chown "$BUILD_UID:$BUILD_GID" "$SCRATCH/cargo-home" "$SCRATCH/home" "$SCRATCH/tmp"
exec setpriv --reuid="$BUILD_UID" --regid="$BUILD_GID" --init-groups \
  env HOME="$SCRATCH/home" CARGO_HOME="$SCRATCH/cargo-home" TMPDIR="$SCRATCH/tmp" \
  PATH="/opt/protoc/bin:$sysroot/bin:/usr/bin:/bin" \
  "$REPO/scripts/ci/verify/build-local-vmm-initramfs.sh" --verify-root --serial --target "$TARGET" \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --runc "$RUNC" --runc-sha256 "$RUNC_SHA256" --output "$OUTPUT"
'
# shellcheck source=scripts/ci/release/runtime-container.sh
. "$repo/scripts/ci/release/runtime-container.sh"
ro_mounts=("$repo" "$busybox" "${rust_std[@]}" "$protoc_zip")
runtime_container_mounts "$job_container" "${ro_mounts[@]}" -- "$parent" ||
  die "the build's paths cannot be mounted"
# shellcheck source=scripts/dev/cpu-slice.sh
. "$repo/scripts/dev/cpu-slice.sh"
cpu_slice_docker_args
started="$(date +%s)"
# The job's bounded cargo network settings (cli-release.yaml), when set,
# reach the probe build's git dependency fetches too (#2691), and a caller's
# CARGO_BUILD_JOBS bounds its parallelism.
docker run --rm --init ${CPU_SLICE_DOCKER_ARGS[@]+"${CPU_SLICE_DOCKER_ARGS[@]}"} "${RUNTIME_MOUNTS[@]}" \
  -e BUILD_UID="$uid" -e BUILD_GID="$gid" -e REPO="$repo" -e SCRATCH="$scratch" -e TARGET="$target" \
  -e MEMBERS="$members" -e PROTOC_ZIP="$protoc_zip" \
  -e BUSYBOX="$busybox" -e BUSYBOX_SHA256="$busybox_sha256" -e RUNC="$scratch/runc" -e RUNC_SHA256="$runc_sha256" \
  -e OUTPUT="$output" \
  -e CARGO_HTTP_TIMEOUT -e CARGO_NET_RETRY -e CARGO_BUILD_JOBS \
  "$image" bash -c "$inner" ||
  die "guest root build failed"
chmod -R u+w "${scratch:?}/cargo-home" "${scratch:?}/home" "${scratch:?}/tmp" 2>/dev/null || true
rm -rf "${scratch:?}/cargo-home" "${scratch:?}/home" "${scratch:?}/tmp"
[ -f "$output" ] || die "the build left no guest root"
echo "build-runtime-guest-root: built in $(( $(date +%s) - started ))s sha256=$(sha256sum "$output" | cut -c1-64)"
