#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
usage: build-runtime-igvm.sh --stage0 FILE --buildigvm-tarball FILE --output DIR
                             [--jobs N] [--job-container CONTAINER]

Packages the pinned Oak `stage0_bin` firmware into a measured AMD SEV-SNP IGVM
image (`stage0.igvm`, 128-vCPU VMSA table) using the pinned `buildigvm` source
inside the pinned Rust image from scripts/ci/release/local-runtime-sources.json
(codewire#76). Verifies the output matches the exact pinned size and SHA-256.
EOF
}

die() {
  echo "build-runtime-igvm: $*" >&2
  exit 1
}

stage0="" buildigvm_tarball="" output="" jobs=4 job_container=""
while [ $# -gt 0 ]; do
  case "$1" in
    --stage0) stage0="${2:-}"; shift 2 ;;
    --buildigvm-tarball) buildigvm_tarball="${2:-}"; shift 2 ;;
    --output) output="${2:-}"; shift 2 ;;
    --jobs) jobs="${2:-}"; shift 2 ;;
    --job-container) job_container="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ "$jobs" =~ ^([1-9]|1[0-6])$ ]] || die "--jobs must be 1 to 16"
absolute_file() {
  case "$2" in /*) ;; *) die "--$1 must be an absolute path" ;; esac
  [ "$1" = output ] || { [ -f "$2" ] && [ ! -L "$2" ]; } || die "--$1 is not a regular file"
}
for name in stage0 buildigvm_tarball output; do
  absolute_file "${name//_/-}" "${!name}"
done
[ ! -e "$output" ] || die "output already exists"
parent="$(dirname "$output")"
[ -d "$parent" ] || die "output parent does not exist"
parent="$(cd "$parent" && pwd -P)"
output="$parent/$(basename "$output")"

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
pins="$repo/scripts/ci/release/local-runtime-sources.json"
pin() {
  python3 -c 'import json, sys
value = json.load(open(sys.argv[1]))
for key in sys.argv[2:]:
    value = value[key]
print(value)' "$pins" "$@"
}

[ "$(sha256sum "$stage0" | cut -c1-64)" = "$(pin linux_runtime igvm_stage0 sha256)" ] ||
  die "Oak stage0_bin differs from its pin"
[ "$(sha256sum "$buildigvm_tarball" | cut -c1-64)" = "$(pin linux_runtime igvm_stage0 buildigvm_sha256)" ] ||
  die "buildigvm source tarball differs from its pin"

image="$(pin guest_root_builder image)"
cpucount="$(pin linux_runtime igvm_stage0 cpucount)"
expected_sha256="$(pin linux_runtime igvm_stage0 output_sha256)"
expected_size="$(pin linux_runtime igvm_stage0 output_size)"
uid="$(id -u)" gid="$(id -g)"

scratch="$(mktemp -d "$parent/.igvm-build.XXXXXX")"
chmod 0700 "$scratch"
cleanup() {
  chmod -R u+w "$scratch" 2>/dev/null || true
  rm -rf "$scratch"
}
trap cleanup EXIT

# shellcheck disable=SC2016 # expanded inside the container
inner='
set -euo pipefail
# Resolve the container toolchain sysroot directly and strip /usr/local/cargo/bin
# from PATH so the rustup proxy never tries to sync a parent directory'\''s
# rust-toolchain.toml (such as the repo root in CI). Extract buildigvm under
# /tmp (outside $SCRATCH) so Cargo never walks up into the repository'\''s root
# Cargo.toml workspace when CI mounts the job container workspace.
sysroot="$(rustc --print sysroot)"
mkdir -p /tmp/buildigvm-src "$SCRATCH/target" "$SCRATCH/home" "$SCRATCH/cargo-home"
tar -xzf "$BUILDIGVM_TAR" -C /tmp/buildigvm-src --strip-components=1
groupadd -g "$BUILD_GID" builder 2>/dev/null || true
getent passwd "$BUILD_UID" >/dev/null || useradd -u "$BUILD_UID" -g "$BUILD_GID" -M -d /nonexistent builder
chown -R "$BUILD_UID:$BUILD_GID" /tmp/buildigvm-src "$SCRATCH"
exec setpriv --reuid="$BUILD_UID" --regid="$BUILD_GID" --init-groups \
  env HOME="$SCRATCH/home" CARGO_HOME="$SCRATCH/cargo-home" \
  CARGO_TARGET_DIR="$SCRATCH/target" \
  RUSTC="$sysroot/bin/rustc" \
  PATH="$sysroot/bin:/usr/bin:/bin" \
  bash -c "
set -euo pipefail
cargo build --release --locked --jobs \"\$JOBS\" --manifest-path /tmp/buildigvm-src/Cargo.toml
\"\$SCRATCH/target/release/buildigvm\" \
  --firmware=\"\$STAGE0\" \
  --output=\"\$SCRATCH/stage0.igvm\" \
  --cpucount=\"\$CPUCOUNT\" sev-snp
"
'

# shellcheck source=scripts/ci/release/runtime-container.sh
. "$repo/scripts/ci/release/runtime-container.sh"
runtime_container_mounts "$job_container" "$stage0" "$buildigvm_tarball" -- "$scratch" ||
  die "IGVM build paths cannot be mounted"
# shellcheck source=scripts/dev/cpu-slice.sh
. "$repo/scripts/dev/cpu-slice.sh"
cpu_slice_docker_args

started="$(date +%s)"
docker run --rm --init ${CPU_SLICE_DOCKER_ARGS[@]+"${CPU_SLICE_DOCKER_ARGS[@]}"} \
  "${RUNTIME_MOUNTS[@]}" \
  -e BUILD_UID="$uid" -e BUILD_GID="$gid" \
  -e STAGE0="$stage0" -e BUILDIGVM_TAR="$buildigvm_tarball" \
  -e CPUCOUNT="$cpucount" -e JOBS="$jobs" -e SCRATCH="$scratch" \
  -e CARGO_HTTP_TIMEOUT -e CARGO_NET_RETRY \
  "$image" bash -c "$inner" || die "stage0.igvm build failed"

[ -f "$scratch/stage0.igvm" ] || die "stage0.igvm was not produced"
actual_size="$(stat -c '%s' "$scratch/stage0.igvm")"
actual_sha256="$(sha256sum "$scratch/stage0.igvm" | cut -c1-64)"
[ "$actual_size" = "$expected_size" ] || die "stage0.igvm size $actual_size differs from pinned $expected_size"
[ "$actual_sha256" = "$expected_sha256" ] || die "stage0.igvm SHA-256 $actual_sha256 differs from pinned $expected_sha256"

mkdir -m 0700 "$output"
install -m 0644 "$scratch/stage0.igvm" "$output/stage0.igvm"
echo "build-runtime-igvm: built stage0.igvm (${actual_size}B, cpucount=$cpucount) in $(( $(date +%s) - started ))s"
