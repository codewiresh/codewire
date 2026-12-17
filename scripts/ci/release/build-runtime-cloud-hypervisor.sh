#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
usage: build-runtime-cloud-hypervisor.sh --source-tarball FILE --rust-std FILE
                                         --zig FILE --output DIR [--jobs N]
                                         [--zigbuild-tools DIR]
                                         [--job-container CONTAINER]

Builds the static x86_64-unknown-linux-musl Cloud Hypervisor binary for the
Linux local VM runtime and confidential SEV-SNP pod-runtime (codewire#76) from
the pinned vendored upstream source tarball inside the pinned Rust image from
scripts/ci/release/local-runtime-sources.json, with:
  --no-default-features --features "io_uring,kvm,igvm,sev_snp,fw_cfg"

Because the upstream tarball vendors every crate it builds, the build runs
completely offline (`--offline --locked`) when `--zigbuild-tools` supplies the
pre-built `cargo-zigbuild` binary from `build-local-runtime.sh`. On success,
DIR holds `cloud-hypervisor` (mode 0755).
EOF
}

die() {
  echo "build-runtime-cloud-hypervisor: $*" >&2
  exit 1
}

source_tarball="" rust_std="" zig="" output="" jobs=4 zigbuild_tools="" job_container=""
while [ $# -gt 0 ]; do
  case "$1" in
    --source-tarball) source_tarball="${2:-}"; shift 2 ;;
    --rust-std) rust_std="${2:-}"; shift 2 ;;
    --zig) zig="${2:-}"; shift 2 ;;
    --output) output="${2:-}"; shift 2 ;;
    --jobs) jobs="${2:-}"; shift 2 ;;
    --zigbuild-tools) zigbuild_tools="${2:-}"; shift 2 ;;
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
for name in source_tarball rust_std zig output; do
  absolute_file "${name//_/-}" "${!name}"
done
if [ -n "$zigbuild_tools" ]; then
  case "$zigbuild_tools" in /*) ;; *) die "--zigbuild-tools must be an absolute path" ;; esac
  [ -x "$zigbuild_tools/bin/cargo-zigbuild" ] && [ ! -L "$zigbuild_tools/bin/cargo-zigbuild" ] ||
    die "--zigbuild-tools does not contain bin/cargo-zigbuild"
fi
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

[ "$(sha256sum "$source_tarball" | cut -c1-64)" = "$(pin sources cloud-hypervisor sha256)" ] ||
  die "Cloud Hypervisor source tarball differs from its pin"
[ "$(sha256sum "$rust_std" | cut -c1-64)" = "$(pin guest_root_builder rust_std x86_64-unknown-linux-musl sha256)" ] ||
  die "x86_64-unknown-linux-musl rust-std tarball differs from its pin"
[ "$(sha256sum "$zig" | cut -c1-64)" = "$(pin cw_runtime_builder zig sha256)" ] ||
  die "zig tarball differs from its pin"

image="$(pin guest_root_builder image)"
zigbuild="$(pin cw_runtime_builder cargo_zigbuild)"
rust_std_archive="$(basename "$(pin guest_root_builder rust_std x86_64-unknown-linux-musl url)" .tar.xz)"
features="$(python3 -c 'import json, sys; print(",".join(json.load(open(sys.argv[1]))["linux_runtime"]["cloud_hypervisor"]["features"]))' "$pins")"
expected_version="$(pin linux_runtime cloud_hypervisor version)"
patch_dir="$repo/scripts/ci/release/cloud-hypervisor-patches"
[ -d "$patch_dir" ] && [ ! -L "$patch_dir" ] || die "Cloud Hypervisor patch directory missing: $patch_dir"
uid="$(id -u)" gid="$(id -g)"

scratch="$(mktemp -d "$parent/.ch-build.XXXXXX")"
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
# rust-toolchain.toml (such as the repo root in CI) inside --network none.
sysroot="$(rustc --print sysroot)"
mkdir -p /tmp/rust-std /tmp/zig "$SCRATCH/src" "$SCRATCH/target" "$SCRATCH/home" "$SCRATCH/cargo-home" "$SCRATCH/zig-cache"
tar -xJf "$RUST_STD" -C /tmp/rust-std
cp -a "/tmp/rust-std/$RUST_STD_ARCHIVE/rust-std-x86_64-unknown-linux-musl/lib/rustlib/x86_64-unknown-linux-musl" \
  "$sysroot/lib/rustlib/"
tar -xJf "$ZIG_TAR" -C /tmp/zig --strip-components=1
if [ -n "$ZIGBUILD_TOOLS" ]; then
  tools_bin="$ZIGBUILD_TOOLS/bin"
else
  mkdir -p "$SCRATCH/tools"
  PATH="$sysroot/bin:/usr/bin:/bin" CARGO_HOME="$SCRATCH/cargo-home" cargo install --locked --quiet --jobs "$JOBS" \
    cargo-zigbuild --version "$ZIGBUILD" --root "$SCRATCH/tools"
  tools_bin="$SCRATCH/tools/bin"
fi
tar -xJf "$SRC_TAR" -C "$SCRATCH/src" --strip-components=1
shopt -s nullglob
patches=("$PATCH_DIR"/*.patch)
shopt -u nullglob
for patch_file in "${patches[@]}"; do
  patch -p1 --batch --forward -d "$SCRATCH/src" < "$patch_file"
done
groupadd -g "$BUILD_GID" builder 2>/dev/null || true
getent passwd "$BUILD_UID" >/dev/null || useradd -u "$BUILD_UID" -g "$BUILD_GID" -M -d /nonexistent builder
chown -R "$BUILD_UID:$BUILD_GID" "$SCRATCH"
exec setpriv --reuid="$BUILD_UID" --regid="$BUILD_GID" --init-groups \
  env HOME="$SCRATCH/home" CARGO_HOME="$SCRATCH/cargo-home" \
  CARGO_TARGET_DIR="$SCRATCH/target" \
  XDG_CACHE_HOME="$SCRATCH/zig-cache" \
  ZIG_GLOBAL_CACHE_DIR="$SCRATCH/zig-cache" \
  RUSTC="$sysroot/bin/rustc" \
  PATH="/tmp/zig:$tools_bin:$sysroot/bin:/usr/bin:/bin" \
  bash -c "
set -euo pipefail
cd \"\$SCRATCH/src\"
cargo zigbuild --offline --locked --release --jobs \"\$JOBS\" \
  --target x86_64-unknown-linux-musl \
  -p cloud-hypervisor \
  --no-default-features --features \"\$FEATURES\"
bin=\"\$SCRATCH/target/x86_64-unknown-linux-musl/release/cloud-hypervisor\"
\"\$bin\" --version | grep -qE \"^cloud-hypervisor \${EXPECTED_VERSION}(\\.0)?$\"
\"\$bin\" --help | grep -q -- \"--igvm\"
\"\$bin\" --help | grep -q -- \"--host-data\"
\"\$bin\" --help | grep -q -- \"--fw-cfg-config\"
install -m 0755 \"\$bin\" \"\$SCRATCH/cloud-hypervisor\"
"
'

# shellcheck source=scripts/ci/release/runtime-container.sh
. "$repo/scripts/ci/release/runtime-container.sh"
ro_inputs=("$source_tarball" "$rust_std" "$zig" "$patch_dir")
network_args=()
if [ -n "$zigbuild_tools" ]; then
  ro_inputs+=("$zigbuild_tools")
  network_args=(--network none)
fi
runtime_container_mounts "$job_container" "${ro_inputs[@]}" -- "$scratch" ||
  die "Cloud Hypervisor build paths cannot be mounted"
# shellcheck source=scripts/dev/cpu-slice.sh
. "$repo/scripts/dev/cpu-slice.sh"
cpu_slice_docker_args

started="$(date +%s)"
docker run --rm --init "${network_args[@]}" ${CPU_SLICE_DOCKER_ARGS[@]+"${CPU_SLICE_DOCKER_ARGS[@]}"} \
  "${RUNTIME_MOUNTS[@]}" \
  -e BUILD_UID="$uid" -e BUILD_GID="$gid" \
  -e SRC_TAR="$source_tarball" -e RUST_STD="$rust_std" -e RUST_STD_ARCHIVE="$rust_std_archive" \
  -e ZIG_TAR="$zig" -e ZIGBUILD="$zigbuild" -e ZIGBUILD_TOOLS="$zigbuild_tools" \
  -e FEATURES="$features" -e EXPECTED_VERSION="$expected_version" \
  -e PATCH_DIR="$patch_dir" \
  -e JOBS="$jobs" -e SCRATCH="$scratch" \
  "$image" bash -c "$inner" || die "Cloud Hypervisor build failed"

[ -x "$scratch/cloud-hypervisor" ] || die "Cloud Hypervisor binary was not produced"
mkdir -m 0700 "$output"
install -m 0755 "$scratch/cloud-hypervisor" "$output/cloud-hypervisor"
echo "build-runtime-cloud-hypervisor: built $expected_version ($features) in $(( $(date +%s) - started ))s"
