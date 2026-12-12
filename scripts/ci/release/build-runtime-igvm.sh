#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
usage: build-runtime-igvm.sh --oak-tarball FILE --rust-src FILE
                             --buildigvm-tarball FILE --output DIR
                             [--jobs N] [--job-container CONTAINER]

Builds the hardened SEV-SNP `stage0_bin` firmware from the pinned Project Oak
source tarball plus `scripts/ci/release/igvm-stage0/` (mandatory 0x10c00
SEV-SNP kernel/initrd/cmdline hash verification with strict GUID/length checks
and intact VMPCK0 for Linux `/dev/sev-guest`, without Oak DICE) and packages it
into a measured AMD SEV-SNP IGVM image (`stage0.igvm`, 128-vCPU VMSA table)
using the pinned `buildigvm` source inside the pinned Rust image from
scripts/ci/release/local-runtime-sources.json (codewire#76). Verifies both
`stage0_bin` and `stage0.igvm` match their exact pinned sizes and SHA-256s.
EOF
}

die() {
  echo "build-runtime-igvm: $*" >&2
  exit 1
}

oak_tarball="" rust_src="" buildigvm_tarball="" output="" jobs=4 job_container=""
while [ $# -gt 0 ]; do
  case "$1" in
    --oak-tarball) oak_tarball="${2:-}"; shift 2 ;;
    --rust-src) rust_src="${2:-}"; shift 2 ;;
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
for name in oak_tarball rust_src buildigvm_tarball output; do
  absolute_file "${name//_/-}" "${!name}"
done
[ ! -e "$output" ] || die "output already exists"
parent="$(dirname "$output")"
[ -d "$parent" ] || die "output parent does not exist"
parent="$(cd "$parent" && pwd -P)"
output="$parent/$(basename "$output")"

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
stage0_dir="$repo/scripts/ci/release/igvm-stage0"
[ -d "$stage0_dir" ] && [ ! -L "$stage0_dir" ] || die "missing $stage0_dir"
pins="$repo/scripts/ci/release/local-runtime-sources.json"
pin() {
  python3 -c 'import json, sys
value = json.load(open(sys.argv[1]))
for key in sys.argv[2:]:
    value = value[key]
print(value)' "$pins" "$@"
}

[ "$(sha256sum "$oak_tarball" | cut -c1-64)" = "$(pin linux_runtime igvm_stage0 sha256)" ] ||
  die "Project Oak source tarball differs from its pin"
[ "$(sha256sum "$rust_src" | cut -c1-64)" = "$(pin guest_root_builder rust_src sha256)" ] ||
  die "rust-src tarball differs from its pin"
[ "$(sha256sum "$buildigvm_tarball" | cut -c1-64)" = "$(pin linux_runtime igvm_stage0 buildigvm_sha256)" ] ||
  die "buildigvm source tarball differs from its pin"

image="$(pin guest_root_builder image)"
oak_commit="$(basename "$(pin linux_runtime igvm_stage0 url)" .tar.gz)"
rust_src_archive="$(basename "$(pin guest_root_builder rust_src url)" .tar.xz)"
cpucount="$(pin linux_runtime igvm_stage0 cpucount)"
expected_stage0_sha256="$(pin linux_runtime igvm_stage0 stage0_sha256)"
expected_stage0_size="$(pin linux_runtime igvm_stage0 stage0_size)"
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
# rust-toolchain.toml (such as the repo root in CI). Extract both stage0 and
# buildigvm under /tmp (fixed paths outside $SCRATCH) so Cargo never walks up
# into the repository'\''s root Cargo.toml workspace AND --remap-path-prefix yields
# a bit-for-bit reproducible stage0_bin across runners.
sysroot="$(rustc --print sysroot)"
mkdir -p /tmp/rust-src /tmp/stage0-src /tmp/buildigvm-src /tmp/cargo-home /tmp/home /tmp/stage0-target /tmp/buildigvm-target
tar -xJf "$RUST_SRC_TAR" -C /tmp/rust-src
cp -a "/tmp/rust-src/$RUST_SRC_ARCHIVE/rust-src/lib/rustlib/src" "$sysroot/lib/rustlib/"
rm -rf /tmp/rust-src

# Extract only the 9 minimal stage0 crates + LICENSE from the pinned Oak tarball.
oak_prefix="oak-$OAK_COMMIT"
tar -xzf "$OAK_TAR" -C /tmp/stage0-src --strip-components=1 \
  "$oak_prefix/LICENSE" \
  "$oak_prefix/oak_core" \
  "$oak_prefix/oak_hal" \
  "$oak_prefix/oak_linux_boot_params" \
  "$oak_prefix/oak_sev_snp_attestation_report" \
  "$oak_prefix/oak_sev_guest" \
  "$oak_prefix/sev_serial" \
  "$oak_prefix/stage0" \
  "$oak_prefix/stage0_sev" \
  "$oak_prefix/stage0_bin"

patch -d /tmp/stage0-src -p1 < "$STAGE0_DIR/sev-snp-measured-boot.patch"
cp "$STAGE0_DIR/Cargo.lock" /tmp/stage0-src/Cargo.lock
cp "$STAGE0_DIR/manifests/Cargo.toml" /tmp/stage0-src/Cargo.toml
for crate in oak_core oak_hal oak_linux_boot_params oak_sev_snp_attestation_report oak_sev_guest sev_serial stage0 stage0_sev stage0_bin; do
  cp "$STAGE0_DIR/manifests/$crate/Cargo.toml" "/tmp/stage0-src/$crate/Cargo.toml"
done

tar -xzf "$BUILDIGVM_TAR" -C /tmp/buildigvm-src --strip-components=1
groupadd -g "$BUILD_GID" builder 2>/dev/null || true
getent passwd "$BUILD_UID" >/dev/null || useradd -u "$BUILD_UID" -g "$BUILD_GID" -M -d /nonexistent builder
chown -R "$BUILD_UID:$BUILD_GID" /tmp/stage0-src /tmp/buildigvm-src /tmp/cargo-home /tmp/home /tmp/stage0-target /tmp/buildigvm-target "$SCRATCH"

exec setpriv --reuid="$BUILD_UID" --regid="$BUILD_GID" --init-groups \
  env HOME=/tmp/home CARGO_HOME=/tmp/cargo-home \
  RUSTC="$sysroot/bin/rustc" \
  PATH="$sysroot/bin:/usr/bin:/bin" \
  bash -c "
set -euo pipefail
RUSTC_BOOTSTRAP=1 \
CARGO_TARGET_DIR=/tmp/stage0-target \
RUSTFLAGS=\"-C relocation-model=static -C code-model=large -C target-feature=+rdrand -C opt-level=z --cfg aes_force_soft --cfg polyval_force_soft -C link-arg=-T/tmp/stage0-src/stage0_bin/layout.ld -C link-arg=--defsym=BIOS_SIZE=512K -C link-arg=--strip-all --remap-path-prefix=/tmp/stage0-src=/stage0 --remap-path-prefix=/tmp/cargo-home=/cargo-home\" \
  cargo build --release --locked --jobs \"\$JOBS\" \
    --manifest-path /tmp/stage0-src/Cargo.toml \
    --package stage0_bin --bin stage0_bin \
    --target x86_64-unknown-none \
    -Z build-std=core,alloc \
    -Z build-std-features=compiler-builtins-mem

objcopy --output-target=binary \
  /tmp/stage0-target/x86_64-unknown-none/release/stage0_bin \
  \"\$SCRATCH/stage0_bin\"

CARGO_TARGET_DIR=/tmp/buildigvm-target \
  cargo build --release --locked --jobs \"\$JOBS\" --manifest-path /tmp/buildigvm-src/Cargo.toml

/tmp/buildigvm-target/release/buildigvm \
  --firmware=\"\$SCRATCH/stage0_bin\" \
  --output=\"\$SCRATCH/stage0.igvm\" \
  --cpucount=\"\$CPUCOUNT\" sev-snp
"
'

# shellcheck source=scripts/ci/release/runtime-container.sh
. "$repo/scripts/ci/release/runtime-container.sh"
runtime_container_mounts "$job_container" "$oak_tarball" "$rust_src" "$buildigvm_tarball" "$stage0_dir" -- "$scratch" ||
  die "IGVM build paths cannot be mounted"
# shellcheck source=scripts/dev/cpu-slice.sh
. "$repo/scripts/dev/cpu-slice.sh"
cpu_slice_docker_args

started="$(date +%s)"
docker run --rm --init ${CPU_SLICE_DOCKER_ARGS[@]+"${CPU_SLICE_DOCKER_ARGS[@]}"} \
  "${RUNTIME_MOUNTS[@]}" \
  -e BUILD_UID="$uid" -e BUILD_GID="$gid" \
  -e OAK_TAR="$oak_tarball" -e OAK_COMMIT="$oak_commit" -e RUST_SRC_TAR="$rust_src" \
  -e RUST_SRC_ARCHIVE="$rust_src_archive" -e STAGE0_DIR="$stage0_dir" \
  -e BUILDIGVM_TAR="$buildigvm_tarball" \
  -e CPUCOUNT="$cpucount" -e JOBS="$jobs" -e SCRATCH="$scratch" \
  -e CARGO_HTTP_TIMEOUT -e CARGO_NET_RETRY \
  "$image" bash -c "$inner" || die "stage0.igvm build failed"

[ -f "$scratch/stage0_bin" ] || die "stage0_bin was not produced"
actual_stage0_size="$(stat -c '%s' "$scratch/stage0_bin")"
actual_stage0_sha256="$(sha256sum "$scratch/stage0_bin" | cut -c1-64)"
[ "$actual_stage0_size" = "$expected_stage0_size" ] || die "stage0_bin size $actual_stage0_size differs from pinned $expected_stage0_size"
[ "$actual_stage0_sha256" = "$expected_stage0_sha256" ] || die "stage0_bin SHA-256 $actual_stage0_sha256 differs from pinned $expected_stage0_sha256"

[ -f "$scratch/stage0.igvm" ] || die "stage0.igvm was not produced"
actual_size="$(stat -c '%s' "$scratch/stage0.igvm")"
actual_sha256="$(sha256sum "$scratch/stage0.igvm" | cut -c1-64)"
[ "$actual_size" = "$expected_size" ] || die "stage0.igvm size $actual_size differs from pinned $expected_size"
[ "$actual_sha256" = "$expected_sha256" ] || die "stage0.igvm SHA-256 $actual_sha256 differs from pinned $expected_sha256"

mkdir -m 0700 "$output"
install -m 0644 "$scratch/stage0.igvm" "$output/stage0.igvm"
echo "build-runtime-igvm: built stage0.igvm (${actual_size}B, cpucount=$cpucount) in $(( $(date +%s) - started ))s"
