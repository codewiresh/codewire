#!/usr/bin/env bash
# Execute build-cw-windows.sh against a fake docker and a fake client fetcher
# (#6797): the build context is a credential-free clone of exactly the
# selected commit, the bake call names the Windows target on the trusted
# builder with a local export, and the client keeps the executable only when
# it is exactly the exported file whose SHA-256 record and admission line
# agree. Every mismatch fails. The owner's in-job recovery takes the other
# path without job tokens, and the bake file and Dockerfile run nothing under
# emulation.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly CLIENT="$ROOT/scripts/ci/release/build-cw-windows.sh"
readonly HCL="$ROOT/scripts/ci/release/cw-release-windows.hcl"
readonly DOCKERFILE="$ROOT/scripts/ci/release/cw-release-windows.Dockerfile"

fail() {
  printf '[test-build-cw-windows] ERROR: %s\n' "$*" >&2
  exit 1
}

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/build-cw-windows.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"

source="$work/source"
git init -q "$source"
git -C "$source" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m source
git -C "$source" config http.https://git.example.invalid/.extraheader 'AUTHORIZATION: basic synthetic'
sha="$(git -C "$source" rev-parse HEAD)"

cat >"$work/fetcher" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$#" -eq 1 && -d "$1" ]]
printf synthetic >"$1/ca.crt"; printf synthetic >"$1/client.crt"; printf synthetic >"$1/client.key"
EOF
chmod +x "$work/fetcher"

cat >"$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${FAKE_DOCKER_CALLS:?}"
case "$1 $2" in
  "buildx create"|"buildx rm") exit 0 ;;
  "buildx inspect") printf 'Name: %s\nDriver: remote\nStatus: running\nPlatforms: linux/amd64\n' "$3"; exit 0 ;;
  "buildx bake") ;;
  *) echo "unexpected fake docker command: $*" >&2; exit 1 ;;
esac
dest='' target='' allows=()
for arg in "$@"; do
  case "$arg" in
    cw-release-*.output=type=local,dest=*) dest="${arg#*dest=}" ;;
    --allow=*) allows+=("${arg#--allow=}") ;;
  esac
  target="$arg"
done
[[ -n "$dest" ]]
expected_allows="fs.read=$CW_RELEASE_CONTEXT fs.write=$dest"
[[ "${allows[*]}" == "$expected_allows" ]] || { echo "unexpected entitlements: ${allows[*]}" >&2; exit 1; }
{
  printf 'oidc_request=%s%s\n' "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:+token}" "${ACTIONS_ID_TOKEN_REQUEST_URL:+url}"
  printf 'target=%s\n' "$target"
  printf 'context=%s\n' "$CW_RELEASE_CONTEXT"
  printf 'context_head=%s\n' "$(git -C "$CW_RELEASE_CONTEXT" rev-parse HEAD)"
  printf 'context_config=%s\n' "$(git -C "$CW_RELEASE_CONTEXT" config --list --local | tr '\n' ' ')"
  printf 'version=%s source=%s cache=%s jobs=%s cw_jobs=%s\n' "$CW_RELEASE_VERSION" "$CW_RELEASE_SOURCE_SHA" \
    "$CW_RELEASE_TARGET_CACHE" "${CODEWIRE_CARGO_BUILD_JOBS:-}" "${CW_RELEASE_CARGO_BUILD_JOBS:-}"
  printf 'zig=%s %s zigbuild=%s\n' "$ZIG_VERSION" "$ZIG_X86_64_LINUX_SHA256" "$CARGO_ZIGBUILD_VERSION"
} >"${FAKE_BAKE_RECORD:?}"
[[ -d "$dest" && ! -L "$dest" && -z "$(ls -A "$dest")" ]] ||
  { echo "the local export destination is not an existing empty directory: $dest" >&2; exit 1; }
[[ "$(stat -c %a "$dest")" == 700 ]] || { echo "the local export destination is not private: $dest" >&2; exit 1; }
triple="${target#cw-release-}"
name="cw-${CW_RELEASE_VERSION}-$triple.exe"
printf 'MZ synthetic %s executable\n' "$triple" >"$dest/$name"
chmod 0644 "$dest/$name"
digest="$(sha256sum "$dest/$name" | cut -c1-64)"
admitted_target="$triple" admitted_digest="$digest" admitted_version="$CW_RELEASE_VERSION"
case "${FAKE_EXPORT:-valid}" in
  valid) ;;
  wrong-record) digest="$(printf x | sha256sum | cut -c1-64)" admitted_digest="$digest" ;;
  wrong-admission) admitted_digest="$(printf x | sha256sum | cut -c1-64)" ;;
  wrong-target) admitted_target="x86_64-unknown-linux-musl" ;;
  wrong-version) admitted_version="v9.9.9" ;;
  no-admission) ;;
  extra-file) printf 'extra\n' >"$dest/provenance.json" ;;
  symlink) mv "$dest/$name" "$dest/../real-$name"; ln -s "../real-$name" "$dest/$name" ;;
  failed) echo "fake bake failed" >&2; exit 1 ;;
esac
printf '%s  %s\n' "$digest" "$name" >"$dest/$name.sha256"
if [ "${FAKE_EXPORT:-valid}" != no-admission ]; then
  printf 'cw-windows: admitted target=%s version=%s inputs=380 sha256=%s\n' \
    "$admitted_target" "$admitted_version" "$admitted_digest" >"$dest/$name.admitted"
fi
EOF
chmod +x "$work/bin/docker"

run_client() {
  local out="$1"; shift
  env -i PATH="$work/bin:/usr/local/bin:/usr/bin:/bin" HOME="$work" TMPDIR="$work" RUNNER_TEMP="$work" \
    FAKE_DOCKER_CALLS="$work/docker-calls" FAKE_BAKE_RECORD="$work/bake-record" \
    TRUSTED_BUILDKIT_CLIENT_FETCHER="$work/fetcher" GITHUB_OUTPUT="$work/github-output" \
    ACTIONS_ID_TOKEN_REQUEST_TOKEN=synthetic-request ACTIONS_ID_TOKEN_REQUEST_URL=https://oidc.example.invalid \
    CW_RELEASE_SOURCE_SHA="$sha" CODEWIRE_IN_JOB_BUILD=0 "$@" \
    "${client_under_test:-$CLIENT}" "$source" v1.2.3 x86_64-pc-windows-gnu "$out"
}

# Valid export: keeps exact executable and writes cw_exe_sha256.
: >"$work/github-output"
run_client "$work/out-valid" >"$work/valid.log" 2>&1 || { cat "$work/valid.log" >&2; fail "a valid export was refused"; }
[ "$(ls -A "$work/out-valid")" = "cw-v1.2.3-x86_64-pc-windows-gnu.exe" ] || fail "the output is not exactly the executable"
expected="$(sha256sum "$work/out-valid/cw-v1.2.3-x86_64-pc-windows-gnu.exe" | cut -c1-64)"
grep -Fxq "cw_exe_sha256=$expected" "$work/github-output" || fail "the job output does not carry cw_exe_sha256"
grep -Fxq "target=cw-release-x86_64-pc-windows-gnu" "$work/bake-record" || fail "bake was not asked for the Windows target"
grep -Fxq "context_head=$sha" "$work/bake-record" || fail "the build context is not the selected commit"
grep -q 'extraheader\|AUTHORIZATION\|remote\.' "$work/bake-record" && fail "the job credential reached the build context"
grep -Fxq 'oidc_request=' "$work/bake-record" || fail "the OIDC request credentials outlived the builder login"
[ -z "$(find "$work" -maxdepth 1 -name 'codewire-cw-windows.*')" ] || fail "the client left its private work directory behind"
grep -Fxq "version=v1.2.3 source=$sha cache=warm jobs=8 cw_jobs=8" "$work/bake-record" ||
  fail "the bake variables are not the release's: $(cat "$work/bake-record")"
grep -Fxq 'zig=0.15.2 02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239 zigbuild=0.23.0' "$work/bake-record" ||
  fail "the tool pins are not local-runtime-sources.json's"
grep -q -- '--driver remote --platform linux/amd64' "$work/docker-calls" || fail "the trusted builder was not attached"
grep -q -- "buildx bake --builder codewire-cw-windows-local-0-[0-9]* --progress plain --allow=fs.read=[^ ]*/source --allow=fs.write=[^ ]*/export --file scripts/ci/release/cw-release-windows.hcl --set cw-release-x86_64-pc-windows-gnu.output=type=local,dest=" \
  "$work/docker-calls" || fail "bake was not called on the attached builder with a local export"

# Every mismatch between export and records fails cleanly.
for case in wrong-record wrong-admission wrong-target wrong-version no-admission extra-file symlink failed; do
  if run_client "$work/out-$case" FAKE_EXPORT="$case" >"$work/$case.log" 2>&1; then
    cat "$work/$case.log" >&2
    fail "export case $case was accepted"
  fi
  [ ! -e "$work/out-$case" ] || fail "export case $case left an output"
done

# Wrong source or wrong target or malformed flag fails.
if run_client "$work/out-other" CW_RELEASE_SOURCE_SHA="$(printf '%040d' 0)" >"$work/other.log" 2>&1; then
  fail "a checkout that is not the selected commit was built"
fi
if env -i PATH="$work/bin:/usr/bin:/bin" HOME="$work" TMPDIR="$work" CODEWIRE_IN_JOB_BUILD=0 \
    "$CLIENT" "$source" v1.2.3 x86_64-unknown-linux-musl "$work/out-target" >/dev/null 2>&1; then
  fail "a non-Windows target was accepted"
fi
if run_client "$work/out-flag" CODEWIRE_IN_JOB_BUILD=yes >"$work/flag.log" 2>&1; then
  fail "a malformed recovery flag was accepted"
fi

# In-job recovery runs under clean_env without job tokens or BuildKit attach.
fake_root="$work/fake-root"
mkdir -p "$fake_root/scripts/ci/release" "$fake_root/scripts/ci/setup"
cp "$CLIENT" "$fake_root/scripts/ci/release/build-cw-windows.sh"
cp "$ROOT/scripts/ci/setup/trusted-buildkit.sh" "$fake_root/scripts/ci/setup/"
cp "$ROOT/scripts/ci/release/local-runtime-sources.json" "$fake_root/scripts/ci/release/"
cat >"$fake_root/scripts/ci/release/fetch-pinned.sh" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  *protoc*) python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1], "w").writestr("bin/protoc", "")' "$3" ;;
  *nasm*)
    d="$(mktemp -d)"
    mkdir -p "$d/root/usr/bin"
    printf '#!/usr/bin/env bash\necho "NASM version 2.16.01"\n' >"$d/root/usr/bin/nasm"
    chmod +x "$d/root/usr/bin/nasm"
    printf '2.0\n' >"$d/debian-binary"
    tar -cJf "$d/control.tar.xz" -C "$d" debian-binary
    tar -cJf "$d/data.tar.xz" -C "$d/root" usr
    rm -f "$3"
    ar q "$3" "$d/debian-binary" "$d/control.tar.xz" "$d/data.tar.xz" >/dev/null 2>&1
    rm -rf "$d"
    ;;
  *zig*) d="$(mktemp -d)"; mkdir "$d/zig-x86_64-linux-0.15.2"; tar -cJf "$3" -C "$d" zig-x86_64-linux-0.15.2 ;;
  *) echo "unexpected fetch-pinned URL: $1" >&2; exit 1 ;;
esac
FAKE
cat >"$fake_root/scripts/ci/release/cw-release-windows-build.sh" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
[ "$(nasm -version)" = "NASM version 2.16.01" ]
env | LC_ALL=C sort >"$HOME/in-job-env.build"
mkdir -p "$CW_RELEASE_OUT"
name="cw-$CW_RELEASE_VERSION-$CW_RELEASE_TARGET.exe"
printf 'in-job %s\n' "$CW_RELEASE_TARGET" >"$CW_RELEASE_OUT/$name"
digest="$(sha256sum "$CW_RELEASE_OUT/$name" | cut -c1-64)"
printf '%s  %s\n' "$digest" "$name" >"$CW_RELEASE_OUT/$name.sha256"
printf 'cw-windows: admitted target=%s version=%s inputs=5 sha256=%s\n' \
  "$CW_RELEASE_TARGET" "$CW_RELEASE_VERSION" "$digest" >"$CW_RELEASE_OUT/$name.admitted"
FAKE
cat >"$work/bin/cargo" <<'FAKE'
#!/usr/bin/env bash
env | LC_ALL=C sort >"$HOME/in-job-env.cargo"
FAKE
chmod +x "$fake_root"/scripts/ci/release/*.sh "$work/bin/cargo"
: >"$work/docker-calls"
client_under_test="$fake_root/scripts/ci/release/build-cw-windows.sh"
run_client "$work/out-in-job" CODEWIRE_IN_JOB_BUILD=1 \
  ACTIONS_RUNTIME_TOKEN=synthetic-runtime GITHUB_TOKEN=synthetic-job \
  >"$work/in-job.log" 2>&1 || { cat "$work/in-job.log" >&2; fail "the in-job recovery failed"; }
grep -q 'buildx' "$work/docker-calls" && fail "the in-job recovery attached the builder"
[ "$(cat "$work/out-in-job/cw-v1.2.3-x86_64-pc-windows-gnu.exe")" = "in-job x86_64-pc-windows-gnu" ] ||
  fail "the in-job recovery did not keep its own build"
for seen in build cargo; do
  if grep -Eq '^(ACTIONS_|GITHUB_TOKEN=|FAKE_DOCKER_CALLS=|TRUSTED_BUILDKIT_)' "$work/in-job-env.$seen"; then
    fail "the in-job $seen step saw a job token or job variable"
  fi
done

# Mutation: without drop_oidc, OIDC credentials reach the build.
sed '/^  drop_oidc$/d' "$CLIENT" >"$fake_root/scripts/ci/release/build-cw-windows.sh"
if grep -q '^  drop_oidc$' "$fake_root/scripts/ci/release/build-cw-windows.sh"; then fail "the OIDC mutation did not apply"; fi
run_client "$work/out-oidc-mutant" >"$work/oidc-mutant.log" 2>&1 || { cat "$work/oidc-mutant.log" >&2; fail "the OIDC mutant did not build"; }
client_under_test=''
grep -Fxq 'oidc_request=tokenurl' "$work/bake-record" || fail "the test cannot see OIDC credentials reach the build"

# Direct test of cw-release-windows-build.sh: touches source mtimes without
# touching .git, strips AWS_LC_SYS_NO_ASM / AWS_LC_SYS_PREBUILT_NASM /
# CODEWIRE_LOCAL_RUNTIME, refuses release secrets, and admits the PE executable
# and Cargo dep-info via cw_windows_package.py.
inbuild="$work/inbuild"
mkdir -p "$inbuild/src/crates/a/src" "$inbuild/target" "$inbuild/bin"
git -C "$inbuild/src" init -q
printf '[toolchain]\nchannel = "1.100.0"\n' >"$inbuild/src/rust-toolchain.toml"
printf 'fn main() {}\n' >"$inbuild/src/crates/a/src/main.rs"
git -C "$inbuild/src" add -A
git -C "$inbuild/src" -c user.name=t -c user.email=t@example.invalid commit -q -m src
: >"$inbuild/compiled-later"
cat >"$inbuild/bin/rustc" <<'FAKE'
#!/usr/bin/env bash
echo 'rustc 1.100.0 (0ef1bc386 2026-11-09)'
FAKE
cat >"$inbuild/bin/fake-zigbuild" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
stale="$(find . -path ./.git -prune -o ! -newer "$FAKE_COMPILED_LATER" -print | head -1)"
[ -z "$stale" ] || { echo "stale source mtime: $stale" >&2; exit 9; }
[ -z "$(find .git -newer "$FAKE_COMPILED_LATER" -print -quit)" ] || { echo ".git was touched" >&2; exit 9; }
[ "$CARGO_TARGET_DIR" = "$FAKE_WARM_TARGET" ] || { echo "not the warm target" >&2; exit 9; }
soft_nofile="$(ulimit -Sn)"
[ "$soft_nofile" = unlimited ] || [ "$soft_nofile" -ge 4096 ] ||
  { echo "RLIMIT_NOFILE soft limit stayed too low for COFF ThinLTO link: $soft_nofile" >&2; exit 9; }
for forbidden in CODEWIRE_LOCAL_RUNTIME AWS_LC_SYS_NO_ASM AWS_LC_SYS_PREBUILT_NASM; do
  [ -z "${!forbidden+set}" ] || { echo "$forbidden leaked into Windows build env" >&2; exit 9; }
done
out_dir="$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release"
mkdir -p "$out_dir"
python3 -B - "$out_dir/cw.exe" "$out_dir/cw.d" "$PWD/crates/a/src/main.rs" <<'PY'
import json, os, struct, sys
exe_path, dep_path, main_rs = sys.argv[1:4]
record = json.dumps({
    "package_version": os.environ["CODEWIRE_VERSION"],
    "rustc": "rustc 1.100.0 (0ef1bc386 2026-11-09)",
    "source_revision": os.environ["CODEWIRE_SOURCE_REVISION"],
    "source_tree_sha256": os.environ["CODEWIRE_SOURCE_TREE_SHA256"],
    "target": "x86_64-pc-windows-gnu",
}, sort_keys=True, separators=(",", ":")).encode() + b"\n"
data = bytearray(0x200)
data[:2] = b"MZ"
struct.pack_into("<I", data, 0x3C, 0x80)
data[0x80:0x84] = b"PE\0\0"
struct.pack_into("<H", data, 0x84, 0x8664)
data += b"\0codewire-cw-build-record-v1\0" + struct.pack("<I", len(record)) + record + b"\x5a" * 64
open(exe_path, "wb").write(data)
open(dep_path, "w").write(f"{exe_path}: {main_rs}\n")
PY
FAKE
chmod +x "$inbuild/bin/rustc" "$inbuild/bin/fake-zigbuild"
age_source() {
  find "$inbuild/src" -exec touch -h -d '2001-01-01 00:00:00' {} +
  touch -d '2002-01-01 00:00:00' "$inbuild/compiled-later"
}
run_inbuild() {
  local script="$1" out="$2"; shift 2
  (
    ulimit -Sn 1024
    env -i PATH="$inbuild/bin:/usr/local/bin:/usr/bin:/bin" HOME="$work" TMPDIR="$work" \
      CW_RELEASE_SRC="$inbuild/src" CW_RELEASE_SCRIPTS="$ROOT/scripts" CW_RELEASE_OUT="$out" \
      CW_RELEASE_WARM_TARGET="$inbuild/target" FAKE_WARM_TARGET="$inbuild/target" \
      FAKE_COMPILED_LATER="$inbuild/compiled-later" CW_RELEASE_TARGET=x86_64-pc-windows-gnu \
      CW_RELEASE_VERSION=v1.2.3 CW_RELEASE_TARGET_CACHE=warm CW_RELEASE_BUILD_CMD=fake-zigbuild \
      CODEWIRE_LOCAL_RUNTIME=/nonexistent AWS_LC_SYS_NO_ASM=1 AWS_LC_SYS_PREBUILT_NASM=1 "$@" "$script"
  )
}
age_source
run_inbuild "$ROOT/scripts/ci/release/cw-release-windows-build.sh" "$inbuild/out" >"$work/inbuild.log" 2>&1 ||
  { cat "$work/inbuild.log" >&2; fail "cw-release-windows-build.sh failed"; }
[ "$(cd "$inbuild/out" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort | tr '\n' ' ')" = \
  "cw-v1.2.3-x86_64-pc-windows-gnu.exe cw-v1.2.3-x86_64-pc-windows-gnu.exe.admitted cw-v1.2.3-x86_64-pc-windows-gnu.exe.sha256 " ] ||
  fail "the in-build Windows export is not the executable and its two records"
(cd "$inbuild/out" && sha256sum -c --quiet cw-v1.2.3-x86_64-pc-windows-gnu.exe.sha256) ||
  fail "the in-build Windows SHA-256 record is wrong"
if run_inbuild "$ROOT/scripts/ci/release/cw-release-windows-build.sh" "$inbuild/out-secret" \
    AWS_SECRET_ACCESS_KEY=synthetic >"$work/inbuild-secret.log" 2>&1; then
  fail "cw-release-windows-build.sh accepted a release secret"
fi
# shellcheck disable=SC2016 # the literal line to remove
grep -v '^find "\$src" -path "\$src/.git" -prune -o -exec touch -h {} +$' \
  "$ROOT/scripts/ci/release/cw-release-windows-build.sh" >"$inbuild/mutant.sh"
chmod +x "$inbuild/mutant.sh"
if cmp -s "$inbuild/mutant.sh" "$ROOT/scripts/ci/release/cw-release-windows-build.sh"; then fail "the mtime mutation did not apply"; fi
age_source
if run_inbuild "$inbuild/mutant.sh" "$inbuild/out-mutant" >"$work/inbuild-mutant.log" 2>&1; then
  fail "a Windows build that keeps the clone's mtimes was accepted"
fi
grep -q 'stale source mtime' "$work/inbuild-mutant.log" || fail "the Windows mtime mutant failed for another reason"

# Static checks: linux/amd64 only, no emulation, isolated per-target caches, pinned protoc and nasm.
grep -c 'platforms *= \["linux/amd64"\]' "$HCL" | grep -qx 2 || fail "the bake file does not pin linux/amd64 twice"
grep -Eqi 'qemu|binfmt|linux/arm64|--platform' "$HCL" "$DOCKERFILE" && fail "the Windows release build mentions emulation or another platform"
grep -Fxq "FROM scratch AS cw-x86_64-pc-windows-gnu" "$DOCKERFILE" || fail "no export target for x86_64-pc-windows-gnu"
ids="$(grep -o -- '--mount=type=cache,id=[^,]*' "$DOCKERFILE" | sed 's/.*id=//')"
[ "$(printf '%s\n' "$ids" | wc -l)" -eq 3 ] || fail "the Windows build stage does not keep exactly three caches"
for id in $ids; do
  case "$id" in
    *-x86_64-pc-windows-gnu) ;;
    *) fail "builder cache $id is not Windows-specific" ;;
  esac
done
[ -z "$(printf '%s\n' "$ids" | sort | uniq -d)" ] || fail "duplicate Windows builder cache ids"
grep -Fq 'CARGO_BUILD_JOBS        = CW_RELEASE_CARGO_BUILD_JOBS' "$HCL" || fail "the Windows compile does not take its Cargo job bound"
if grep -Eq 'cache-(to|from)|sccache' "$HCL" "$DOCKERFILE"; then
  fail "the Windows release build reaches a cache other than the builder's"
fi
grep -Fq "$(sed -n "s/^readonly PROTOC_SHA256='\(.*\)'$/\1/p" "$CLIENT")" "$ROOT/deployments/docker/rust-base.Dockerfile" ||
  fail "the in-job protoc pin differs from rust-base.Dockerfile's"
grep -Fq "$(sed -n "s/^readonly NASM_URL='\(.*\)'$/\1/p" "$CLIENT")" "$DOCKERFILE" ||
  fail "the in-job nasm URL differs from cw-release-windows.Dockerfile's"
grep -Fq "$(sed -n "s/^readonly NASM_SHA256='\(.*\)'$/\1/p" "$CLIENT")" "$DOCKERFILE" ||
  fail "the in-job nasm SHA-256 pin differs from cw-release-windows.Dockerfile's"
grep -Fq "test \"\$(/opt/nasm/bin/nasm -version)\" = 'NASM version 2.16.01'" "$DOCKERFILE" ||
  fail "cw-release-windows.Dockerfile does not assert the pinned nasm version"
grep -Fq 'ENV PATH="/opt/nasm/bin:' "$DOCKERFILE" ||
  fail "cw-release-windows.Dockerfile does not put /opt/nasm/bin on PATH"
if grep -Eq 'AWS_LC_SYS_(NO_ASM|PREBUILT_NASM)=' "$ROOT/scripts/ci/release/cw-release-windows-build.sh" "$DOCKERFILE"; then
  fail "the Windows release build sets AWS_LC_SYS_NO_ASM or AWS_LC_SYS_PREBUILT_NASM"
fi

echo "build-cw-windows: OK (valid export, 8 refused exports, wrong source/target/flag, in-job recovery without tokens, OIDC-drop mutant, in-build script + mtime mutant, static)"
