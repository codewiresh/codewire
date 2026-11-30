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
  *zig*) d="$(mktemp -d)"; mkdir "$d/zig-x86_64-linux-0.15.2"; tar -cJf "$3" -C "$d" zig-x86_64-linux-0.15.2 ;;
esac
FAKE
cat >"$fake_root/scripts/ci/release/cw-release-windows-build.sh" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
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

# Static checks: linux/amd64 only, no emulation, isolated per-target caches, pinned protoc.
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

echo "build-cw-windows: OK (valid export, 8 refused exports, wrong source/target/flag, in-job recovery without tokens, OIDC-drop mutant, static)"
