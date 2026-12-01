#!/usr/bin/env bash
# Build the Windows x86_64 release cw.exe on the trusted BuildKit builder and
# verify it (#6797). The job submits the build, receives the executable and
# checks it; the builder cross-compiles it with cargo-zigbuild
# (cw-release-windows.Dockerfile). The owner's recovery,
# CODEWIRE_IN_JOB_BUILD=1 (trusted-buildkit.sh), builds it in the job instead
# when the runner toolchain carries the Windows target.
#
# Usage: build-cw-windows.sh SOURCE_DIR VERSION TARGET OUTPUT_DIR
#
# SOURCE_DIR is the checkout of the selected commit, VERSION the release tag
# (vX.Y.Z), TARGET x86_64-pc-windows-gnu. OUTPUT_DIR gets exactly
# cw-VERSION-TARGET.exe. With GITHUB_OUTPUT set, cw_exe_sha256 is written to it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/ci/setup/trusted-buildkit.sh
source "$ROOT/scripts/ci/setup/trusted-buildkit.sh"

# The protoc and nasm pins rust-base.Dockerfile and cw-release-windows.Dockerfile
# install on the builder.
readonly PROTOC_URL='https://github.com/protocolbuffers/protobuf/releases/download/v35.1/protoc-35.1-linux-x86_64.zip'
readonly PROTOC_SHA256='6930ebf62bd4ea607b98fff052596c6ee564b9835b4ce172c75a3f53ae9d91b7'
readonly NASM_URL='https://deb.debian.org/debian/pool/main/n/nasm/nasm_2.16.01-1_amd64.deb'
readonly NASM_SHA256='0180693ad5d2da8b36e7d73b9b596dc3e9f900238e3de699976c0576875b878f'
readonly CW_RELEASE_TARGET_CACHE_DEFAULT='warm'
# Same Cargo job bound as build-cw-linux.sh so parallel compiles fit the builder.
readonly CW_RELEASE_CARGO_JOBS_DEFAULT=8

die() {
  echo "build-cw-windows: $*" >&2
  exit 1
}

[ "$#" -eq 4 ] || die "usage: build-cw-windows.sh SOURCE_DIR VERSION TARGET OUTPUT_DIR"
source_dir="$1" version="$2" target="$3" output_dir="$4"
case "$target" in
  x86_64-pc-windows-gnu) ;;
  *) die "TARGET must be x86_64-pc-windows-gnu, got: $target" ;;
esac
case "$version" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) die "VERSION must look like vX.Y.Z, got: $version" ;;
esac
source_dir="$(cd "$source_dir" && pwd -P)" || die "SOURCE_DIR is not a directory"
[ ! -e "$output_dir" ] || die "OUTPUT_DIR must not exist yet: $output_dir"
source_sha="${CW_RELEASE_SOURCE_SHA:-$(git -C "$source_dir" rev-parse HEAD)}"
[[ "$source_sha" =~ ^[0-9a-f]{40}$ ]] || die "the source revision is not a commit id: $source_sha"
[ "$(git -C "$source_dir" rev-parse HEAD)" = "$source_sha" ] ||
  die "the checkout is not the selected source revision $source_sha"
name="cw-$version-$target.exe"

# The zig and cargo-zigbuild pins release delivery shares (local-runtime-sources.json).
read -r zig_version zig_sha256 zigbuild_version < <(python3 -c '
import json, sys
pins = json.load(open(sys.argv[1]))["cw_runtime_builder"]
print(pins["zig"]["version"], pins["zig"]["sha256"], pins["cargo_zigbuild"])' \
  "$ROOT/scripts/ci/release/local-runtime-sources.json")

umask 077
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/codewire-cw-windows.XXXXXX")"
builder=''
cleanup() {
  if [ -n "$builder" ]; then
    DOCKER_CONFIG="$work/docker-config" timeout 30 docker buildx rm "$builder" >/dev/null 2>&1 || true
  fi
  find "$work/trusted-buildkit-tls" "$work/docker-config" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf -- "$work"
}
trap cleanup EXIT

# Forgejo's OIDC claims name the workflow, not the job: drop the ID-token
# request credentials as soon as the builder client-certificate login is done,
# and before any compile.
drop_oidc() {
  unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL
}

# verify_export DIR: exactly the executable, its SHA-256 line and the admission
# line for this target and version, all three agreeing.
verify_export() {
  local dir="$1" actual digest recorded admitted
  actual="$(cd "$dir" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort | tr '\n' ' ')"
  [ "$actual" = "$name $name.admitted $name.sha256 " ] ||
    die "the export is not exactly $name and its two records: $actual"
  for file in "$name" "$name.sha256" "$name.admitted"; do
    [ -f "$dir/$file" ] && [ ! -L "$dir/$file" ] || die "$file is not a regular file"
  done
  digest="$(sha256sum "$dir/$name" | cut -c1-64)"
  recorded="$(cat "$dir/$name.sha256")"
  [ "$recorded" = "$digest  $name" ] || die "$name does not match its exported SHA-256 record"
  admitted="$(cat "$dir/$name.admitted")"
  [[ "$admitted" =~ ^cw-windows:\ admitted\ target=([^ ]+)\ version=([^ ]+)\ inputs=([1-9][0-9]*)\ sha256=([0-9a-f]{64})$ ]] ||
    die "$name has no admission record: $admitted"
  [ "${BASH_REMATCH[1]}" = "$target" ] || die "$name was admitted for ${BASH_REMATCH[1]}"
  [ "${BASH_REMATCH[2]}" = "$version" ] || die "$name was admitted as version ${BASH_REMATCH[2]}"
  [ "${BASH_REMATCH[4]}" = "$digest" ] || die "$name is not the executable that was admitted"
}

build_remote() {
  local context="$work/source"
  # A fresh clone of exactly this commit: the checkout's own .git may carry a
  # job credential, which must never reach the builder or its cache.
  git init -q "$context"
  git -C "$context" -c protocol.file.allow=always fetch -q --depth 1 \
    --upload-pack='git -c uploadpack.allowAnySHA1InWant=true upload-pack' \
    "file://$source_dir" "$source_sha"
  git -C "$context" checkout -q --detach FETCH_HEAD
  [ "$(git -C "$context" rev-parse HEAD)" = "$source_sha" ] || die "the build context is not $source_sha"
  ! git -C "$context" config --local --get-regexp '^(http\..*extraheader|remote\.|credential\.)' >/dev/null ||
    die "the build context's git configuration names a remote or credential"
  mkdir -m 0700 "$work/export" "$work/docker-config" "$work/trusted-buildkit-tls"
  builder="codewire-cw-windows-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-$$"
  trusted_buildkit_attach "$builder" "$work/docker-config" "$work/trusted-buildkit-tls"
  drop_oidc
  (
    cd "$ROOT"
    DOCKER_CONFIG="$work/docker-config" \
      CW_RELEASE_CONTEXT="$context" \
      CW_RELEASE_DOCKERFILE="$ROOT/scripts/ci/release/cw-release-windows.Dockerfile" \
      CW_RELEASE_SCRIPTS="$ROOT/scripts" \
      CW_RELEASE_VERSION="$version" \
      CW_RELEASE_SOURCE_SHA="$source_sha" \
      CW_RELEASE_TARGET_CACHE="${CW_RELEASE_TARGET_CACHE:-$CW_RELEASE_TARGET_CACHE_DEFAULT}" \
      CW_RELEASE_CARGO_BUILD_JOBS="$CW_RELEASE_CARGO_JOBS_DEFAULT" \
      ZIG_VERSION="$zig_version" ZIG_X86_64_LINUX_SHA256="$zig_sha256" \
      CARGO_ZIGBUILD_VERSION="$zigbuild_version" \
      docker buildx bake --builder "$builder" --progress plain \
        --allow="fs.read=$context" --allow="fs.write=$work/export" \
        --file scripts/ci/release/cw-release-windows.hcl \
        --set "cw-release-$target.output=type=local,dest=$work/export" \
        "cw-release-$target"
  )
  verify_export "$work/export"
  mkdir -m 0700 "$output_dir"
  cp "$work/export/$name" "$output_dir/$name"
}

# clean_env COMMAND...: run COMMAND with an explicit environment and none of
# the job's tokens (job, Actions runtime or OIDC request credentials).
clean_env() {
  env -i \
    PATH="$work/protoc/bin:$work/nasm/usr/bin:$work/zig-x86_64-linux-$zig_version:$work/tools/bin:$PATH" \
    HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" LANG=C.UTF-8 \
    ${CARGO_HOME:+CARGO_HOME="$CARGO_HOME"} ${RUSTUP_HOME:+RUSTUP_HOME="$RUSTUP_HOME"} \
    ${CARGO_HTTP_TIMEOUT:+CARGO_HTTP_TIMEOUT="$CARGO_HTTP_TIMEOUT"} \
    ${CARGO_NET_RETRY:+CARGO_NET_RETRY="$CARGO_NET_RETRY"} \
    "$@"
}

build_in_job() {
  drop_oidc
  "$ROOT/scripts/ci/release/fetch-pinned.sh" "$PROTOC_URL" "$PROTOC_SHA256" "$work/protoc.zip"
  unzip -q "$work/protoc.zip" -d "$work/protoc"
  "$ROOT/scripts/ci/release/fetch-pinned.sh" "$NASM_URL" "$NASM_SHA256" "$work/nasm.deb"
  mkdir -p "$work/nasm"
  if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --extract "$work/nasm.deb" "$work/nasm"
  else
    ar p "$work/nasm.deb" data.tar.xz | tar -xJf - -C "$work/nasm"
  fi
  "$ROOT/scripts/ci/release/fetch-pinned.sh" \
    "https://ziglang.org/download/$zig_version/zig-x86_64-linux-$zig_version.tar.xz" \
    "$zig_sha256" "$work/zig.tar.xz"
  tar -xJf "$work/zig.tar.xz" -C "$work"
  clean_env cargo install --locked --root "$work/tools" cargo-zigbuild --version "$zigbuild_version"
  clean_env \
    CW_RELEASE_SRC="$source_dir" \
    CW_RELEASE_SCRIPTS="$ROOT/scripts" \
    CW_RELEASE_OUT="$work/export" \
    CW_RELEASE_TARGET="$target" \
    CW_RELEASE_VERSION="$version" \
    CW_RELEASE_SOURCE_SHA="$source_sha" \
    CW_RELEASE_TARGET_CACHE=cold \
    "$ROOT/scripts/ci/release/cw-release-windows-build.sh"
  verify_export "$work/export"
  mkdir -m 0700 "$output_dir"
  cp "$work/export/$name" "$output_dir/$name"
}

if trusted_buildkit_in_job; then
  build_in_job
else
  build_remote
fi

cw_exe_sha256="$(sha256sum "$output_dir/$name" | cut -c1-64)"
printf 'build-cw-windows: %s sha256=%s\n' "$name" "$cw_exe_sha256"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'cw_exe_sha256=%s\n' "$cw_exe_sha256" >> "$GITHUB_OUTPUT"
fi
