#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
usage: build-local-runtime.sh linux --source-sha SHA --version VERSION --output DIR
       build-local-runtime.sh helper --output DIR
       build-local-runtime.sh macos --linux DIR --source-sha SHA [--helper DIR | --dry-run-unsigned-helper FILE] --output DIR
       build-local-runtime.sh linux|macos --check

Builds the local VM runtime a release's cws embed, from this checkout: the
macOS target (#2539) and the Linux x86_64 target (#2733). Run it from the
release source; its scripts are that source's own.

linux   x86_64 Linux with Docker, from a checkout whose HEAD is SHA. Takes
        the arm64 and x86_64 kernels from the parts cache or builds them in
        the pinned Arch container; builds the arm64 and x86_64 guest roots and
        the aarch64 and x86_64 sealed cw runtimes (a cw of VERSION) in the
        pinned Rust container; fetches the pinned Cloud Hypervisor and
        virtiofsd and the third-party sources. It never changes the host's
        Rust toolchain. For the macOS target DIR gets initramfs.cpio, kernel/,
        sources/, cw-runtime-aarch64/ and built/ (the cache records of its
        parts built in this run). For the Linux target DIR gets linux-x86_64/,
        a local runtime directory whose one target is linux-x86_64 (the linux
        fragment; scripts/dev/linux-local-runtime.py), and linux-x86_64-built/,
        the cache records of its parts built in this run, which name only
        blobs of that target.
helper  An Apple silicon Mac. Writes DIR/recipe, the recipe of the Developer
        ID-signed VZ helper on this Mac (#1905), and, when the parts cache
        has none for it, DIR/codewire-vz-runner: the helper built here, not
        yet signed. The release's sign-helper job signs and notarizes it
        (sign-macos-helper.sh); nothing here signs.
macos   An Apple silicon Mac. Takes e2fsprogs and git from the parts cache or
        builds them, fetches the Mac-side sources, and packs the macOS target
        from the Linux job's DIR (with its aarch64 cw runtime) and the
        Developer ID-signed VZ helper: --helper DIR names one signed in this
        run (DIR holds codewire-vz-runner, recipe and provenance.json), and
        otherwise it comes from the parts cache. It is never built or signed
        here. DIR/runtime is the one local runtime every release cw embeds:
        the macOS target merged with the Linux job's linux-x86_64 fragment.
        DIR/built gets this job's and the Linux job's cache records, all of
        which now name only blobs the release publishes.

Only a release's publishing job writes cache records; nothing here holds a
credential. Set LOCAL_RUNTIME_NO_BUILD=1 to refuse a cache miss instead of
building (the per-push dry run): it then exits 4. LOCAL_RUNTIME_BUILD_ONLY=
kernel-arm64 (a dispatched dry run, #5253) builds a missing arm64 kernel, the
one slow part the Mac's local VM walk needs; a missing x86_64 kernel then
leaves the Linux x86_64 target out instead of being built, and any other miss
exits 4 as LOCAL_RUNTIME_NO_BUILD does. LOCAL_RUNTIME_KERNEL_SOURCE
names an existing Linux clone to build the kernel from instead of cloning.
--check only reports whether that side's slow parts are cached: it exits 0
when all are, and 4 when one would be built.
LOCAL_RUNTIME_LINUX_X86_64_ONLY=1 (linux side only) builds just the Linux
x86_64 target's guest root and sealed cw runtime and packs DIR/linux-x86_64,
leaving out the aarch64 parts the macOS target needs: for a consumer of the
Linux target alone, such as the standard pod-runtime image. Its DIR is not a
release's Linux side.
In a CI job container, LOCAL_RUNTIME_JOB_CONTAINER names that container so the
container builds can reach its files (build-runtime-kernel.sh --job-container);
DIR must then be on its workspace. The build's scratch is a directory beside
DIR, whose filesystem must allow executing files. LOCAL_RUNTIME_JOBS bounds each kernel, cache-prep and cw build's parallel jobs
(default 16 for full builds, 4 for single-target LOCAL_RUNTIME_LINUX_X86_64_ONLY
builds); CARGO_BUILD_JOBS overrides guest-root parallelism (default 6 for full
builds, where each guest root compiles two independent reproducibility builds at
once, or 4 for single-target builds). The linux side fetches every pinned
download first, builds missing kernels side by side, and then builds all four
independent guest-root and cw-runtime artifacts side by side in disjoint staging
directories (or the two x86_64 artifacts side by side when
LOCAL_RUNTIME_LINUX_X86_64_ONLY=1).
EOF
}

die() {
  echo "build-local-runtime: $*" >&2
  exit 1
}

log() {
  echo "build-local-runtime: $*"
}

mode="${1:-}"
[ -n "$mode" ] || { usage >&2; exit 2; }
shift
linux_dir="" source_sha="" version="" output="" check="" helper_dir="" dry_run_unsigned_helper=""
while [ $# -gt 0 ]; do
  case "$1" in
    --check) check=1; shift ;;
    --linux) linux_dir="${2:-}"; shift 2 ;;
    --helper) helper_dir="${2:-}"; shift 2 ;;
    --dry-run-unsigned-helper) dry_run_unsigned_helper="${2:-}"; shift 2 ;;
    --source-sha) source_sha="${2:-}"; shift 2 ;;
    --version) version="${2:-}"; shift 2 ;;
    --output) output="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
case "$mode" in
  linux) [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || die "the linux side runs on x86_64 Linux"
         [ -z "$linux_dir" ] || die "--linux is for the macos side"
         [ -n "$check" ] || [[ "$source_sha" =~ ^[0-9a-f]{40}$ ]] || die "--source-sha must be the release commit"
         [ -n "$check" ] || [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] ||
           die "--version must be the release version vMAJOR.MINOR.PATCH" ;;
  macos) [ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || die "the macos side runs on an Apple silicon Mac"
         [ -n "$check" ] ||
           case "$linux_dir" in /*) [ -d "$linux_dir" ] || die "--linux is not a directory" ;; *) die "--linux must be absolute" ;; esac
         [ -n "$check" ] || [[ "$source_sha" =~ ^[0-9a-f]{40}$ ]] || die "--source-sha must be the release commit"
         [ -z "$helper_dir" ] ||
           case "$helper_dir" in /*) [ -d "$helper_dir" ] || die "--helper is not a directory" ;; *) die "--helper must be absolute" ;; esac
         if [ -n "$dry_run_unsigned_helper" ]; then
           [ -z "$helper_dir" ] || die "pass --helper or --dry-run-unsigned-helper, not both"
           [ "${LOCAL_RUNTIME_NO_BUILD:-}" = 1 ] ||
             die "--dry-run-unsigned-helper is only allowed with LOCAL_RUNTIME_NO_BUILD=1 (dry run)"
           case "$dry_run_unsigned_helper" in
             /*) [ -f "$dry_run_unsigned_helper" ] && [ ! -L "$dry_run_unsigned_helper" ] ||
                   die "--dry-run-unsigned-helper is not a regular file" ;;
             *) die "--dry-run-unsigned-helper must be absolute" ;;
           esac
         fi ;;
  helper) [ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || die "the helper is built on an Apple silicon Mac"
          [ -z "$check$linux_dir$source_sha$helper_dir$dry_run_unsigned_helper" ] || die "helper takes only --output" ;;
  *) die "mode must be linux, helper or macos" ;;
esac
[ "$mode" = linux ] || [ -z "$version" ] || die "--version is for the linux side"
[ "$mode" = macos ] || [ -z "$helper_dir" ] || die "--helper is for the macos side"
[ "$mode" = macos ] || [ -z "$dry_run_unsigned_helper" ] || die "--dry-run-unsigned-helper is for the macos side"
if [ -n "$check" ]; then
  [ -z "$output$linux_dir$source_sha$version$helper_dir$dry_run_unsigned_helper" ] || die "--check takes no other argument"
else
  case "$output" in /*) ;; *) die "--output must be an absolute path" ;; esac
  [ ! -e "$output" ] || die "output already exists"
fi
case "${LOCAL_RUNTIME_BUILD_ONLY:-}" in
  '') ;;
  kernel-arm64)
    [ -z "${LOCAL_RUNTIME_NO_BUILD:-}" ] || die "set LOCAL_RUNTIME_NO_BUILD or LOCAL_RUNTIME_BUILD_ONLY, not both" ;;
  *) die "LOCAL_RUNTIME_BUILD_ONLY may name only kernel-arm64" ;;
esac
case "${LOCAL_RUNTIME_LINUX_X86_64_ONLY:-}" in
  '') ;;
  1) [ "$mode" = linux ] || die "LOCAL_RUNTIME_LINUX_X86_64_ONLY is for the linux side"
     [ -z "${LOCAL_RUNTIME_BUILD_ONLY:-}" ] ||
       die "set LOCAL_RUNTIME_BUILD_ONLY or LOCAL_RUNTIME_LINUX_X86_64_ONLY, not both" ;;
  *) die "LOCAL_RUNTIME_LINUX_X86_64_ONLY may be only 1" ;;
esac
case "${LOCAL_RUNTIME_MISSING_PARTS_FILE:-}" in
  ''|/*) ;;
  *) die "LOCAL_RUNTIME_MISSING_PARTS_FILE must be an absolute path" ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
release_dir="$root/scripts/ci/release"
pins="$release_dir/local-runtime-sources.json"
# The parts compile inside the workstation CPU slice when there is one, and
# their builder containers follow it there (#4126).
if [ "$mode" = linux ] && [ -z "$check" ]; then
  # shellcheck source=scripts/dev/cpu-slice.sh
  . "$root/scripts/dev/cpu-slice.sh"
  cpu_slice_enter build-local-runtime
fi
parts="$release_dir/local_runtime_parts.py"
pin() {
  python3 -c 'import json, sys
value = json.load(open(sys.argv[1]))
for key in sys.argv[2:]:
    value = value[key]
print(value)' "$pins" "$@"
}
# Every cw the Linux side builds, and its document, name this commit.
if [ "$mode" = linux ] && [ -z "$check" ]; then
  [ "$(git -C "$root" rev-parse HEAD)" = "$source_sha" ] || die "--source-sha is not this checkout's HEAD"
fi
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -c1-64; else shasum -a 256 "$1" | cut -c1-64; fi
}
# Bounded, logged attempts that fail a stalled connection in seconds (#2691).
fetch() {
  local url="$1" digest="$2" target="$3"
  "$release_dir/fetch-pinned.sh" "$url" "$digest" "$target" || die "download failed: $url"
}
# Record every missing slow part (part + recipe SHA) for callers, report them
# on stderr, and exit 4.
report_missing_parts() {
  local entry part recipe formatted=""
  if [ -n "${LOCAL_RUNTIME_MISSING_PARTS_FILE:-}" ]; then
    : >"$LOCAL_RUNTIME_MISSING_PARTS_FILE"
  fi
  for entry in "$@"; do
    part="${entry%% *}"
    recipe="${entry#* }"
    if [ -n "${LOCAL_RUNTIME_MISSING_PARTS_FILE:-}" ]; then
      printf '%s %s\n' "$part" "$recipe" >>"$LOCAL_RUNTIME_MISSING_PARTS_FILE"
    fi
    formatted+="${formatted:+, }$part (recipe $recipe)"
  done
  echo "build-local-runtime: missing cached slow part(s): $formatted; this run builds no slow parts (cli-release.yaml populates cw/v1/runtime-parts/)" >&2
  exit 4
}

# A cached part, or a build the caller asks for; returns 0 when cached, 1 to
# build it, and 2 for an x86_64 kernel that LOCAL_RUNTIME_BUILD_ONLY leaves out.
cached() {
  local part="$1" recipe="$2" dir="$3" status=0
  python3 "$parts" fetch --part "$part" --recipe "$recipe" --dir "$dir" || status=$?
  case "$status" in
    0) return 0 ;;
    3) if [ -n "${LOCAL_RUNTIME_BUILD_ONLY:-}" ]; then
         [ "$part" != "$LOCAL_RUNTIME_BUILD_ONLY" ] || return 1
         case "$part" in
           kernel-x86_64|cloud-hypervisor-x86_64|igvm-stage0-x86_64) return 2 ;;
         esac
         if [ -n "${LOCAL_RUNTIME_MISSING_PARTS_FILE:-}" ]; then
           printf '%s %s\n' "$part" "$recipe" >"$LOCAL_RUNTIME_MISSING_PARTS_FILE"
         fi
         echo "build-local-runtime: $part (recipe $recipe) is not cached and this run builds only $LOCAL_RUNTIME_BUILD_ONLY" >&2
         exit 4
       fi
       if [ -n "${LOCAL_RUNTIME_NO_BUILD:-}" ]; then
         report_missing_parts "$part $recipe"
       fi
       return 1 ;;
    *) die "the $part cache could not be read" ;;
  esac
}
# The cache record of a part built in this run, into RECORDS.
record() {
  local part="$1" recipe="$2" dir="$3" records="${4:-$output/built}"
  python3 "$parts" record --part "$part" --recipe "$recipe" --dir "$dir" > "$records/$recipe.json"
}
# Copy a built part's output files from FROM into DIR.
outputs() {
  local part="$1" from="$2" dir="$3"
  python3 -c 'import shutil, sys
sys.path.insert(0, sys.argv[1])
import local_runtime_parts as parts
for name in parts.PARTS[sys.argv[2]]["outputs"]:
    shutil.copy2(f"{sys.argv[3]}/{name}", f"{sys.argv[4]}/{name}")' "$release_dir" "$part" "$from" "$dir"
}

# Remove orphaned scratch directories left by killed runs, skipping any owned
# by a still-running process on this host (#7308).
sweep_orphaned_scratch_dirs() {
  local dir="$1" host entry owner_host owner_pid swept=0
  host="$(hostname 2>/dev/null || uname -n)"
  for entry in "$dir"/.codewire-local-runtime.* "$dir"/.guest-root.* "$dir"/.cw-runtime.*; do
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
  [ "$swept" -eq 0 ] || log "swept $swept orphaned scratch dir(s) in $dir"
}

log_disk_usage() {
  local phase="$1" path="$2"
  log "disk space ($phase): df -h $path"
  df -h "$path" 2>/dev/null || true
  log "inodes ($phase): df -i $path"
  df -i "$path" 2>/dev/null || true
}

# The parts' builds install and run tools under the scratch, so it sits beside
# DIR rather than in TMPDIR, which may be mounted noexec (#4324). --check runs
# nothing from it.
output_parent=""
disk_diag_enabled=0
if [ -n "$check" ]; then
  work="$(mktemp -d "${TMPDIR:-/tmp}/codewire-local-runtime.XXXXXX")"
else
  output_parent="$(dirname "$output")"
  sweep_orphaned_scratch_dirs "$output_parent"
  work="$(mktemp -d "$output_parent/.codewire-local-runtime.XXXXXX")"
  printf '%s:%s\n' "$(hostname 2>/dev/null || uname -n)" "$$" >"$work/.pid"
fi
chmod 0700 "$work"
cleanup() {
  local rc=$?
  if [ "$disk_diag_enabled" -eq 1 ] && [ "$rc" -ne 0 ]; then
    log_disk_usage failure "$output_parent"
  fi
  chmod -R u+w "$work" 2>/dev/null || true
  rm -rf "$work"
  if [ "$disk_diag_enabled" -eq 1 ]; then
    log_disk_usage end "$output_parent"
  fi
}
trap cleanup EXIT
if [ -z "$check" ]; then
  printf '#!/bin/sh\nexit 0\n' >"$work/exec-probe"
  chmod 0700 "$work/exec-probe"
  "$work/exec-probe" 2>/dev/null ||
    die "$output_parent does not allow executing files (noexec mount); give --output on a filesystem that does"
  rm -f "$work/exec-probe"
  log_disk_usage start "$output_parent"
  disk_diag_enabled=1
fi
if [ "$mode" = helper ]; then
  mkdir -m 0700 "$output"
elif [ -z "$check" ]; then
  mkdir -m 0700 "$output" "$output/built"
  [ "$mode" != linux ] || mkdir -m 0700 "$output/linux-x86_64-built"
fi

host_facts() {
  python3 -c 'import json, platform, subprocess, sys
json.dump({"macos": platform.mac_ver()[0],
           "sdk": subprocess.check_output(["xcrun", "--show-sdk-version"], text=True).strip(),
           "clang": subprocess.check_output(["xcrun", "clang", "--version"], text=True).splitlines()[0]},
          open(sys.argv[1], "w"))' "$work/host.json"
}

# Whether each slow part of this side is cached, without reading its blobs.
check() {
  local part status recipe
  local -a facts=() missing=()
  if [ "$mode" = macos ]; then
    host_facts
    facts=(--host-facts "$work/host.json")
  fi
  for part in $( [ "$mode" = linux ] && echo kernel-arm64 kernel-x86_64 cloud-hypervisor-x86_64 igvm-stage0-x86_64 ||
                 echo e2fsprogs-macos git-macos vz-runner-macos ); do
    recipe="$(python3 "$parts" recipe --part "$part" "${facts[@]}")"
    status=0
    python3 "$parts" present --part "$part" --recipe "$recipe" || status=$?
    case "$status" in
      0) ;;
      3) missing+=("$part $recipe") ;;
      *) die "the $part cache could not be read" ;;
    esac
  done
  [ "${#missing[@]}" -eq 0 ] || report_missing_parts "${missing[@]}"
}

# The pinned kernel source and bc, once for every kernel this run builds.
linux_source=""
kernel_source() {
  [ -z "$linux_source" ] || return 0
  if [ -n "${LOCAL_RUNTIME_KERNEL_SOURCE:-}" ]; then
    # A developer's existing clone; the recipe checks its commit and tree.
    linux_source="$LOCAL_RUNTIME_KERNEL_SOURCE"
  else
    local tag commit
    tag="v$(pin sources linux version)"
    commit="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["source_commit"])' \
      "$root/scripts/ci/verify/linux-vmm-kernel/provenance.json")"
    linux_source="$work/linux"
    git clone -q --depth 1 --branch "$tag" \
      https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git "$linux_source"
    [ "$(git -C "$linux_source" rev-parse HEAD)" = "$commit" ] || die "$tag is not the pinned kernel commit"
  fi
  local container
  container="$(docker create "$(pin kernel_bc image)")"
  docker cp "$container:$(pin kernel_bc path)" "$work/bc" >/dev/null
  docker rm "$container" >/dev/null
  [ "$(sha256_of "$work/bc")" = "$(pin kernel_bc sha256)" ] || die "bc differs from its pin"
}

# The ARCH kernel part in DIR from the parts cache; a miss is added to
# kernels_missing (and with LOCAL_RUNTIME_NO_BUILD stops the run). An x86_64
# miss that LOCAL_RUNTIME_BUILD_ONLY leaves out clears linux_target.
kernel_lookup() {
  local arch="$1" dir="$2" part="kernel-$1" recipe status=0
  recipe="$(python3 "$parts" recipe --part "$part")"
  cached "$part" "$recipe" "$dir" || status=$?
  case "$status" in
    0) log "$part cached (recipe $recipe)" ;;
    1) log "$part not cached (recipe $recipe); building it"
       kernels_missing+=("$arch") ;;
    *) log "$part not cached (recipe $recipe); this run builds only $LOCAL_RUNTIME_BUILD_ONLY, so it packs no Linux x86_64 target"
       linux_target=false ;;
  esac
}

# Build the ARCH kernel part into DIR in the pinned Arch container; its record
# goes to RECORDS. kernel_source has run.
kernel_build() {
  local arch="$1" dir="$2" records="$3" part="kernel-$1" recipe
  recipe="$(python3 "$parts" recipe --part "$part")"
  mkdir -m 0700 "$work/$part-build"
  "$release_dir/build-runtime-kernel.sh" --arch "$arch" --source "$linux_source" --bc "$work/bc" \
    --output "$work/$part-build/kernel" --jobs "${LOCAL_RUNTIME_JOBS:-4}" ${job_container_args[@]+"${job_container_args[@]}"}
  mkdir -m 0700 "$dir"
  outputs "$part" "$work/$part-build/kernel" "$dir"
  record "$part" "$recipe" "$dir" "$records"
  chmod -R u+w "${work:?}/$part-build" 2>/dev/null || true
  rm -rf "${work:?}/$part-build"
}
kernel-arm64() { kernel_build arm64 "$output/kernel" "$output/built"; }
kernel-x86_64() { kernel_build x86_64 "$work/kernel-x86_64" "$output/linux-x86_64-built"; }

# Run each named function in its own subshell at the same time, every line it
# writes prefixed with its name, and fail when any fails. The functions write
# disjoint paths and share only this run's read-only inputs.
side_by_side() {
  local name pid failed=0
  local -a pids=()
  for name in "$@"; do
    ( "$name" ) > >(sed -u "s/^/[$name] /") 2>&1 &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || failed=1
  done
  [ "$failed" = 0 ] || die "a part built side by side failed; its lines above say which"
}

# Fetch workspace Cargo dependencies and compile the pinned cargo-zigbuild once
# inside the pinned Rust image so both target chains reuse them read-only
# instead of repeating cargo-zigbuild compilation and four crates.io fetches.
prepare_rust_cache() {
  local prep="$work/rust-cache" image zigbuild uid gid started fetch_targets
  image="$(pin guest_root_builder image)"
  zigbuild="$(pin cw_runtime_builder cargo_zigbuild)"
  uid="$(id -u)" gid="$(id -g)"
  fetch_targets="x86_64-unknown-linux-gnu x86_64-unknown-linux-musl"
  if [ -z "${LOCAL_RUNTIME_LINUX_X86_64_ONLY:-}" ]; then
    fetch_targets="$fetch_targets aarch64-unknown-linux-musl"
  fi
  mkdir -m 0700 "$prep"
  # shellcheck disable=SC2016 # expanded inside the container
  local inner='
set -euo pipefail
groupadd -g "$BUILD_GID" builder 2>/dev/null || true
getent passwd "$BUILD_UID" >/dev/null || useradd -u "$BUILD_UID" -g "$BUILD_GID" -M -d /nonexistent builder
mkdir "$PREP/cargo-home" "$PREP/home" "$PREP/tools"
chown "$BUILD_UID:$BUILD_GID" "$PREP/cargo-home" "$PREP/home" "$PREP/tools"
exec setpriv --reuid="$BUILD_UID" --regid="$BUILD_GID" --init-groups \
  env HOME="$PREP/home" CARGO_HOME="$PREP/cargo-home" \
  bash -c "
set -euo pipefail
fetch_args=()
for fetch_target in \$FETCH_TARGETS; do
  fetch_args+=(--target \"\$fetch_target\")
done
cargo fetch --locked --manifest-path \"\$REPO/Cargo.toml\" \"\${fetch_args[@]}\"
cargo install --locked --quiet --jobs \"\$JOBS\" cargo-zigbuild --version \"\$ZIGBUILD\" --root \"\$PREP/tools\"
rm -rf \"\$PREP/cargo-home/registry/src\" \"\$PREP/cargo-home/git/checkouts\"
"
'
  # shellcheck source=scripts/ci/release/runtime-container.sh
  . "$release_dir/runtime-container.sh"
  runtime_container_mounts "${LOCAL_RUNTIME_JOB_CONTAINER:-}" "$root" -- "$prep" ||
    die "the shared Rust cache paths cannot be mounted"
  cpu_slice_docker_args
  started="$(date +%s)"
  docker run --rm --init ${CPU_SLICE_DOCKER_ARGS[@]+"${CPU_SLICE_DOCKER_ARGS[@]}"} "${RUNTIME_MOUNTS[@]}" \
    -e BUILD_UID="$uid" -e BUILD_GID="$gid" -e REPO="$root" -e PREP="$prep" \
    -e FETCH_TARGETS="$fetch_targets" \
    -e ZIGBUILD="$zigbuild" -e JOBS="$(cw_cargo_build_jobs)" \
    -e CARGO_HTTP_TIMEOUT -e CARGO_NET_RETRY \
    "$image" bash -c "$inner" || die "shared Cargo cache and cargo-zigbuild preparation failed"
  rm -rf "${prep:?}/home"
  log "prepared shared Cargo cache and cargo-zigbuild in $(( $(date +%s) - started ))s"
}

# Parallelism for Cargo builds: on the trusted-medium warm VM (59 vCPUs,
# 95 GiB RAM, 156 GiB free Docker disk), full runs launch all four independent
# builds at once — both cw runtimes at 16 jobs each and both guest roots at 6
# jobs each (build-local-vmm-initramfs.sh runs two concurrent reproducibility
# builds per guest root, so 16+16+12+12 = 56 peak jobs, dropping to 32 once the
# guest roots finish in ~3-5 min). Single-target runs
# (LOCAL_RUNTIME_LINUX_X86_64_ONLY=1) default to 4 jobs per build unless the
# caller overrides LOCAL_RUNTIME_JOBS / CARGO_BUILD_JOBS (codewire#7426).
cw_cargo_build_jobs() {
  if [ -z "${LOCAL_RUNTIME_LINUX_X86_64_ONLY:-}" ]; then
    printf '%s\n' "${LOCAL_RUNTIME_JOBS:-16}"
  else
    printf '%s\n' "${LOCAL_RUNTIME_JOBS:-4}"
  fi
}

guest_root_cargo_build_jobs() {
  if [ -n "${CARGO_BUILD_JOBS:-}" ]; then
    printf '%s\n' "$CARGO_BUILD_JOBS"
  elif [ -z "${LOCAL_RUNTIME_LINUX_X86_64_ONLY:-}" ]; then
    printf '%s\n' "${LOCAL_RUNTIME_JOBS:-6}"
  else
    printf '%s\n' "${LOCAL_RUNTIME_JOBS:-4}"
  fi
}

# The TARGET guest root at FILE: the sealed probe built twice, with the pinned
# Alpine BusyBox and official runc, in the pinned Rust container (not on the
# runner's sealed toolchain).
guest_root() {
  local target="$1" file="$2" member jobs stage
  jobs="$(guest_root_cargo_build_jobs)"
  log "building the $target guest root (jobs=$jobs)"
  member="$(pin initramfs_inputs "$target" busybox member)"
  mkdir "$work/busybox-$target"
  tar -xzf "$work/busybox-$target.apk" -C "$work/busybox-$target" "$member" 2>/dev/null ||
    die "the $target BusyBox package holds no $member"
  # Stage in a disjoint parent directory under $work so concurrent builders'
  # orphan-scratch sweeps cannot race before .pid files are written.
  stage="$work/stage-guest-root-$target"
  mkdir -m 0700 "$stage"
  CARGO_BUILD_JOBS="$jobs" \
    "$release_dir/build-runtime-guest-root.sh" --target "$target" --busybox "$work/busybox-$target/$member" \
    --runc "$work/runc-$target" "${rust_std[@]}" --protoc-zip "$work/protoc.zip" \
    --cargo-cache "$work/rust-cache/cargo-home" \
    --output "$stage/$(basename "$file")" ${job_container_args[@]+"${job_container_args[@]}"}
  mv "$stage/$(basename "$file")" "$file"
  rmdir "$stage"
  rm -rf "${work:?}/busybox-$target"
}

# The sealed TARGET cw runtime in DIR, a cw of the release version built from
# this checkout with no local runtime embedded.
cw_runtime() {
  local target="$1" dir="$2" jobs stage
  jobs="$(cw_cargo_build_jobs)"
  log "building the $target cw runtime (jobs=$jobs)"
  # Stage in a disjoint parent directory under $work so concurrent builders'
  # orphan-scratch sweeps cannot race before .pid files are written.
  stage="$work/stage-cw-runtime-$target"
  mkdir -m 0700 "$stage"
  local -a sccache_args=()
  if [ -f "$work/sccache.tar.gz" ]; then
    sccache_args=(--sccache "$work/sccache.tar.gz")
    if [ "${CODEWIRE_SCCACHE_MODE:-disabled}" = local ] \
        && [ -n "${CODEWIRE_SCCACHE_LOCAL_DIR:-}" ] \
        && [ -d "$CODEWIRE_SCCACHE_LOCAL_DIR" ] \
        && [ ! -L "$CODEWIRE_SCCACHE_LOCAL_DIR" ] \
        && [ -w "$CODEWIRE_SCCACHE_LOCAL_DIR" ]; then
      # Separate per-target cache directory so parallel x86_64 and aarch64
      # cw-runtime containers never contend on the same disk cache (#7909).
      local target_sccache_dir="$CODEWIRE_SCCACHE_LOCAL_DIR/$target"
      mkdir -p "$target_sccache_dir"
      chmod 0700 "$target_sccache_dir"
      sccache_args+=(--sccache-dir "$target_sccache_dir")
    fi
  fi
  "$release_dir/build-runtime-cw.sh" --target "$target" --version "$version" "${rust_std[@]}" \
    --protoc-zip "$work/protoc.zip" --zig "$work/zig.tar.xz" \
    --cargo-cache "$work/rust-cache/cargo-home" --zigbuild-tools "$work/rust-cache/tools" \
    ${sccache_args[@]+"${sccache_args[@]}"} \
    --output "$stage/$(basename "$dir")" --jobs "$jobs" ${job_container_args[@]+"${job_container_args[@]}"}
  mv "$stage/$(basename "$dir")" "$dir"
  rmdir "$stage"
}

# The four independent Rust builds (guest root and sealed cw runtime for each
# target). Full runs execute all four side by side; single-target
# LOCAL_RUNTIME_LINUX_X86_64_ONLY runs execute both x86_64 builds side by side
# in disjoint staging directories so guest-root never sits behind cw-runtime.
aarch64-guest-root() { guest_root aarch64-unknown-linux-musl "$output/initramfs.cpio"; }
aarch64-cw-runtime() { cw_runtime aarch64-unknown-linux-musl "$output/cw-runtime-aarch64"; }
x86_64-cw-runtime() { cw_runtime x86_64-unknown-linux-musl "$work/cw-runtime-x86_64"; }
x86_64-guest-root() { guest_root x86_64-unknown-linux-musl "$work/initramfs-x86_64.cpio"; }

linux_part_lookup() {
  local part="$1" dir="$2" recipe status=0
  recipe="$(python3 "$parts" recipe --part "$part")"
  cached "$part" "$recipe" "$dir" || status=$?
  case "$status" in
    0) log "$part cached (recipe $recipe)" ;;
    1) log "$part not cached (recipe $recipe); building it"
       linux_parts_missing+=("$part") ;;
    *) log "$part not cached (recipe $recipe); this run builds only $LOCAL_RUNTIME_BUILD_ONLY, so it packs no Linux x86_64 target"
       linux_target=false ;;
  esac
}

cloud_hypervisor_build() {
  local dir="$work/cloud-hypervisor-x86_64" recipe jobs
  recipe="$(python3 "$parts" recipe --part cloud-hypervisor-x86_64)"
  jobs="$(cw_cargo_build_jobs)"
  mkdir -m 0700 "$work/ch-build"
  "$release_dir/build-runtime-cloud-hypervisor.sh" \
    --source-tarball "$work/cloud-hypervisor-src.tar.xz" \
    --rust-std "$work/rust-std-x86_64-unknown-linux-musl.tar.xz" \
    --zig "$work/zig.tar.xz" \
    --zigbuild-tools "$work/rust-cache/tools" \
    --output "$work/ch-build/out" --jobs "$jobs" \
    ${job_container_args[@]+"${job_container_args[@]}"}
  mkdir -m 0700 "$dir"
  outputs cloud-hypervisor-x86_64 "$work/ch-build/out" "$dir"
  record cloud-hypervisor-x86_64 "$recipe" "$dir" "$output/linux-x86_64-built"
  chmod -R u+w "${work:?}/ch-build" 2>/dev/null || true
  rm -rf "${work:?}/ch-build"
}

igvm_stage0_build() {
  local dir="$work/igvm-stage0-x86_64" recipe jobs
  recipe="$(python3 "$parts" recipe --part igvm-stage0-x86_64)"
  jobs="$(cw_cargo_build_jobs)"
  mkdir -m 0700 "$work/igvm-build"
  "$release_dir/build-runtime-igvm.sh" \
    --oak-tarball "$work/oak-src.tar.gz" \
    --rust-src "$work/rust-src.tar.xz" \
    --buildigvm-tarball "$work/buildigvm.tar.gz" \
    --output "$work/igvm-build/out" --jobs "$jobs" \
    ${job_container_args[@]+"${job_container_args[@]}"}
  mkdir -m 0700 "$dir"
  outputs igvm-stage0-x86_64 "$work/igvm-build/out" "$dir"
  record igvm-stage0-x86_64 "$recipe" "$dir" "$output/linux-x86_64-built"
  chmod -R u+w "${work:?}/igvm-build" 2>/dev/null || true
  rm -rf "${work:?}/igvm-build"
}

linux() {
  job_container_args=()
  [ -z "${LOCAL_RUNTIME_JOB_CONTAINER:-}" ] || job_container_args=(--job-container "$LOCAL_RUNTIME_JOB_CONTAINER")
  # The slow parts first: with LOCAL_RUNTIME_NO_BUILD check every part up front
  # so a miss reports all missing parts and recipes without downloading blobs.
  if [ -n "${LOCAL_RUNTIME_NO_BUILD:-}" ]; then
    check
  fi
  kernels_missing=()
  linux_parts_missing=()
  linux_target=true
  kernel_lookup arm64 "$output/kernel"
  kernel_lookup x86_64 "$work/kernel-x86_64"
  linux_part_lookup cloud-hypervisor-x86_64 "$work/cloud-hypervisor-x86_64"
  linux_part_lookup igvm-stage0-x86_64 "$work/igvm-stage0-x86_64"

  # Every pinned download before any build, so an unreachable origin fails
  # the run in minutes, not after the builds.
  local target
  rust_std=()
  for target in aarch64-unknown-linux-musl x86_64-unknown-linux-musl; do
    fetch "$(pin guest_root_builder rust_std "$target" url)" "$(pin guest_root_builder rust_std "$target" sha256)" \
      "$work/rust-std-$target.tar.xz"
    rust_std+=(--rust-std "$work/rust-std-$target.tar.xz")
  done
  fetch "$(pin guest_root_builder protoc url)" "$(pin guest_root_builder protoc sha256)" "$work/protoc.zip"
  fetch "$(pin cw_runtime_builder zig url)" "$(pin cw_runtime_builder zig sha256)" "$work/zig.tar.xz"
  if { [ "${CODEWIRE_SCCACHE_MODE:-disabled}" = r2 ] && [ -n "${CODEWIRE_SCCACHE_CREDENTIALS_FILE:-}" ] \
        && [ -f "$CODEWIRE_SCCACHE_CREDENTIALS_FILE" ] && [ -s "$CODEWIRE_SCCACHE_CREDENTIALS_FILE" ]; } \
      || { [ "${CODEWIRE_SCCACHE_MODE:-disabled}" = local ] && [ -n "${CODEWIRE_SCCACHE_LOCAL_DIR:-}" ] \
        && [ -d "$CODEWIRE_SCCACHE_LOCAL_DIR" ] && [ ! -L "$CODEWIRE_SCCACHE_LOCAL_DIR" ] \
        && [ -w "$CODEWIRE_SCCACHE_LOCAL_DIR" ]; }; then
    fetch "$(pin cw_runtime_builder sccache url)" "$(pin cw_runtime_builder sccache sha256)" "$work/sccache.tar.gz"
  fi
  if [[ " ${linux_parts_missing[*]} " == *" cloud-hypervisor-x86_64 "* ]]; then
    fetch "$(pin linux_runtime cloud_hypervisor url)" "$(pin linux_runtime cloud_hypervisor sha256)" \
      "$work/cloud-hypervisor-src.tar.xz"
  fi
  if [[ " ${linux_parts_missing[*]} " == *" igvm-stage0-x86_64 "* ]]; then
    fetch "$(pin linux_runtime igvm_stage0 url)" "$(pin linux_runtime igvm_stage0 sha256)" \
      "$work/oak-src.tar.gz"
    fetch "$(pin guest_root_builder rust_src url)" "$(pin guest_root_builder rust_src sha256)" \
      "$work/rust-src.tar.xz"
    fetch "$(pin linux_runtime igvm_stage0 buildigvm_url)" "$(pin linux_runtime igvm_stage0 buildigvm_sha256)" \
      "$work/buildigvm.tar.gz"
  fi
  fetch "$(pin linux_runtime virtiofsd url)" "$(pin linux_runtime virtiofsd sha256)" "$work/virtiofsd.zip"
  fetch "$(pin linux_runtime wirevm url)" "$(pin linux_runtime wirevm sha256)" "$work/wirevm"
  python3 "$release_dir/local_runtime_sources.py" fetch --side linux-host --output "$work/host-sources"
  local guest
  for guest in aarch64-unknown-linux-musl x86_64-unknown-linux-musl; do
    fetch "$(pin initramfs_inputs "$guest" busybox url)" "$(pin initramfs_inputs "$guest" busybox sha256)" \
      "$work/busybox-$guest.apk"
    fetch "$(pin initramfs_inputs "$guest" runc url)" "$(pin initramfs_inputs "$guest" runc sha256)" \
      "$work/runc-$guest"
  done

  # A kernel that missed is built beside the other, from one source clone.
  if [ "${#kernels_missing[@]}" -gt 0 ]; then
    kernel_source
    side_by_side "${kernels_missing[@]/#/kernel-}"
    rm -rf "${work:?}/linux" "${work:?}/bc"
  fi
  # Prepare the Cargo cache and cargo-zigbuild once first so every build reuses
  # them read-only, then run the independent guest-root and cw-runtime builds
  # side by side in disjoint staging directories.
  prepare_rust_cache
  if [[ " ${linux_parts_missing[*]} " == *" cloud-hypervisor-x86_64 "* ]]; then
    cloud_hypervisor_build
    rm -f "$work/cloud-hypervisor-src.tar.xz"
  fi
  if [[ " ${linux_parts_missing[*]} " == *" igvm-stage0-x86_64 "* ]]; then
    igvm_stage0_build
    rm -f "$work/oak-src.tar.gz" "$work/rust-src.tar.xz" "$work/buildigvm.tar.gz"
  fi
  if [ -n "${LOCAL_RUNTIME_LINUX_X86_64_ONLY:-}" ]; then
    [ "$linux_target" = true ] || die "the Linux x86_64 target cannot be packed without its kernel"
    side_by_side x86_64-cw-runtime x86_64-guest-root
  elif [ "$linux_target" = true ]; then
    side_by_side aarch64-guest-root aarch64-cw-runtime x86_64-cw-runtime x86_64-guest-root
  else
    side_by_side aarch64-guest-root aarch64-cw-runtime
  fi
  chmod -R u+w "${work:?}/rust-cache" 2>/dev/null || true
  rm -rf "${work:?}/rust-cache"

  # The macOS target's Linux side.
  python3 "$release_dir/local_runtime_sources.py" fetch --side linux --kernel "$output/kernel" \
    --output "$output/sources"

  # The Linux target, packed as the linux fragment. Its kernel source is the
  # archive above: the same pinned commit. The macOS side packs without it.
  [ "$linux_target" = true ] || return 0
  python3 "$root/scripts/dev/linux-local-runtime.py" pack \
    --kernel "$work/kernel-x86_64/vmlinuz-$(pin sources linux version)-codewire8" \
    --initramfs "$work/initramfs-x86_64.cpio" \
    --igvm "$work/igvm-stage0-x86_64/stage0.igvm" \
    --cloud-hypervisor "$work/cloud-hypervisor-x86_64/cloud-hypervisor" --virtiofsd-zip "$work/virtiofsd.zip" \
    --wirevm "$work/wirevm" \
    --cw-runtime "$work/cw-runtime-x86_64" \
    --components "$output/sources" --components "$work/host-sources" \
    --source-revision "$source_sha" --output "$output/linux-x86_64"
}

# The VZ helper part's recipe on this Mac and, on a cache miss, the helper
# built from this checkout, unsigned (sign-macos-helper.sh signs it).
helper() {
  local recipe status=0 package="$root/crates/codewire-local-vmm/macos-vz-runner" bin
  host_facts
  recipe="$(python3 "$parts" recipe --part vz-runner-macos --host-facts "$work/host.json")"
  printf '%s\n' "$recipe" >"$output/recipe"
  python3 "$parts" present --part vz-runner-macos --recipe "$recipe" || status=$?
  case "$status" in
    0) log "vz-runner-macos cached (recipe $recipe); nothing to sign"
       return 0 ;;
    3) log "vz-runner-macos not cached (recipe $recipe); building it for signing" ;;
    *) die "the vz-runner-macos cache could not be read" ;;
  esac
  # The build stays in this run's work directory, out of the checkout.
  swift build -c release --package-path "$package" --scratch-path "$work/swift"
  bin="$(swift build -c release --package-path "$package" --scratch-path "$work/swift" --show-bin-path)"
  [ -f "$bin/codewire-vz-runner" ] && [ ! -L "$bin/codewire-vz-runner" ] || die "swift build produced no helper"
  install -m 0755 "$bin/codewire-vz-runner" "$output/codewire-vz-runner"
}

# The Developer ID-signed VZ helper part in DIR: signed in this run (its
# record, with the run's provenance, goes to the publishing job) or cached.
signed_helper() {
  local dir="$1" recipe
  recipe="$(python3 "$parts" recipe --part vz-runner-macos --host-facts "$work/host.json")"
  if [ -n "$helper_dir" ]; then
    [ "$(cat "$helper_dir/recipe")" = "$recipe" ] ||
      die "the signed helper was built for another recipe than this Mac's $recipe"
    [ "$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("source_sha", ""))' \
      "$helper_dir/provenance.json")" = "$source_sha" ] || die "the signed helper's provenance names another commit"
    mkdir -m 0700 "$dir"
    outputs vz-runner-macos "$helper_dir" "$dir"
    python3 "$parts" record --part vz-runner-macos --recipe "$recipe" --dir "$dir" \
      --provenance "$helper_dir/provenance.json" >"$output/built/$recipe.json"
    log "vz-runner-macos signed in this run (recipe $recipe)"
  elif cached vz-runner-macos "$recipe" "$dir"; then
    log "vz-runner-macos cached (recipe $recipe)"
  else
    die "the signed VZ helper (recipe $recipe) is not cached; a release signs it in sign-helper and passes --helper"
  fi
}

macos() {
  host_facts
  local part tool name recipe archive
  for part in e2fsprogs-macos git-macos; do
    case "$part" in
      e2fsprogs-macos) tool=macos-ext4-tool.py name=e2fsprogs ;;
      git-macos) tool=macos-git-tool.py name=git ;;
    esac
    recipe="$(python3 "$parts" recipe --part "$part" --host-facts "$work/host.json")"
    if cached "$part" "$recipe" "$output/$part"; then
      log "$part cached (recipe $recipe)"
      continue
    fi
    log "$part not cached (recipe $recipe); building it"
    archive="$work/$(basename "$(pin sources "$name" url)")"
    fetch "$(pin sources "$name" url)" "$(pin sources "$name" sha256)" "$archive"
    mkdir -m 0700 "$work/$part-parent"
    python3 "$root/scripts/dev/$tool" --source-archive "$archive" --output "$work/$part-parent/out"
    mkdir -m 0700 "$output/$part"
    python3 -c 'import shutil, sys
sys.path.insert(0, sys.argv[1])
import local_runtime_parts as parts
for name in parts.PARTS[sys.argv[2]]["outputs"]:
    shutil.copy2(f"{sys.argv[3]}/{name}", f"{sys.argv[4]}/{name}")' \
      "$release_dir" "$part" "$work/$part-parent/out/bundle" "$output/$part"
    record "$part" "$recipe" "$output/$part"
  done
  local helper_args=()
  if [ -n "$dry_run_unsigned_helper" ]; then
    # Dry-run fallback when vz-runner-macos is not yet cached: pack the
    # freshly built unsigned helper with an ad-hoc signature so the Mac walk
    # exercises the new helper code without widening release signing trust or
    # writing a cache record.
    log "vz-runner-macos not cached; dry run ad-hoc signs the helper built in this run (no cache record written)"
    helper_args=(--unsigned-helper "$dry_run_unsigned_helper")
  else
    signed_helper "$output/vz-runner-macos"
    helper_args=(--helper "$output/vz-runner-macos/codewire-vz-runner")
  fi
  python3 "$release_dir/local_runtime_sources.py" fetch --side macos --output "$output/sources"
  # The macOS target, with the aarch64 cw runtime the Linux job built.
  local cw_runtime=()
  [ ! -d "$linux_dir/cw-runtime-aarch64" ] || cw_runtime=(--cw-runtime "$linux_dir/cw-runtime-aarch64")
  python3 "$root/scripts/dev/macos-local-runtime.py" \
    --kernel "$linux_dir/kernel/Image-$(pin sources linux version)-codewire8" \
    --initramfs "$linux_dir/initramfs.cpio" \
    --e2fsprogs "$output/e2fsprogs-macos" --git "$output/git-macos" \
    "${helper_args[@]}" \
    --components "$linux_dir/sources" --components "$output/sources" \
    ${cw_runtime[@]+"${cw_runtime[@]}"} \
    --pack "$work/runtime-macos" --source-revision "$source_sha"
  # The one document every release cw embeds: the macOS target and, from a
  # source that builds it, the Linux job's linux-x86_64 fragment (#2733).
  local fragments=(--dir "$work/runtime-macos")
  [ ! -d "$linux_dir/linux-x86_64" ] || fragments+=(--dir "$linux_dir/linux-x86_64")
  python3 "$release_dir/cw_release.py" merge-local-runtime --output "$output/runtime" "${fragments[@]}"
  cp "$linux_dir"/built/*.json "$output/built/" 2>/dev/null || true
  # The fragment's records name its blobs, which the merged runtime publishes.
  [ ! -d "$linux_dir/linux-x86_64" ] || cp "$linux_dir"/linux-x86_64-built/*.json "$output/built/" 2>/dev/null || true
}

if [ -n "$check" ]; then
  check
  log "$mode side: every slow part is cached"
elif [ "$mode" = helper ]; then
  helper
  log "helper complete: $output"
else
  "$mode"
  log "$mode side complete: $output"
fi
