#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
# CI names these in Actions variables and the job context; the scripts
# require them.
export CODEWIRE_IMAGE_REGISTRY=registry.example.invalid
export GITHUB_SERVER_URL=https://forgejo-internal.tail.example.invalid/
export CODEWIRE_SOURCE_URL=https://git.example.invalid/codewire/codewire.git
export CODEWIRE_R2_CACHE_ENDPOINT=https://r2-cache.example.invalid
export CODEWIRE_CI_SCCACHE_BUCKET_PROTECTED=example-ci-cache-protected
export CODEWIRE_CI_SCCACHE_BUCKET_UNTRUSTED=example-ci-cache-untrusted

fail() {
  printf '[test-build-push-runtime-images] ERROR: %s\n' "$*" >&2
  exit 1
}

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/build-push-runtime-images.XXXXXX")"
trap 'rm -rf "$work"' EXIT
fixture="$work/fixture"
mkdir -p "$fixture/scripts/ci/images" "$fixture/bin" "$fixture/tmp"
cp "$ROOT/scripts/ci/images/build-push-runtime-images.sh" \
  "$fixture/scripts/ci/images/build-push-runtime-images.sh"
cp "$ROOT/scripts/ci/images/verify-fp-reuse.py" \
  "$fixture/scripts/ci/images/verify-fp-reuse.py"
cp "$ROOT/scripts/ci/images/pipeline-identity.sh" \
  "$fixture/scripts/ci/images/pipeline-identity.sh"
mkdir -p "$fixture/scripts/ci/trust"
cp "$ROOT/scripts/ci/trust/codewire-runtime-signing.pub" \
  "$fixture/scripts/ci/trust/codewire-runtime-signing.pub"
mkdir -p "$fixture/scripts/ci/setup"
cp "$ROOT/scripts/ci/setup/trusted-buildkit.sh" \
  "$fixture/scripts/ci/setup/trusted-buildkit.sh"
# The trusted builder's client tuple: three private files, or a refused read.
cat >"$fixture/scripts/ci/setup/fetch-openbao-trusted-buildkit-client.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[ "${FAKE_TRUSTED_CLIENT:-valid}" = valid ] || { echo 'OpenBao refused the publisher login' >&2; exit 1; }
for file in ca.crt client.crt client.key; do printf 'synthetic\n' >"$1/$file"; done
SH
chmod 0755 "$fixture/scripts/ci/setup/fetch-openbao-trusted-buildkit-client.sh"
cat >"$fixture/scripts/ci/setup/fetch-openbao-harbor-credentials.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' 'robot$codewire+publisher' >"$1"
printf '%s\n' 'synthetic-harbor-password' >"$2"
SH
chmod 0755 "$fixture/scripts/ci/setup/fetch-openbao-harbor-credentials.sh"

cat >"$fixture/bin/docker" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$DOCKER_LOG"
if [ "${1:-}" = login ]; then
  cat >/dev/null
  exit 0
fi
if [ "${1:-} ${2:-} ${3:-}" = 'buildx imagetools inspect' ]; then
  reference="${!#}"
  if [ "${4:-}" = '--format' ] && [ "${5:-}" = '{{json .Image}}' ]; then
    revision="${FAKE_REVISION:-0123456789abcdef0123456789abcdef01234567}"
    verity_root_hash="${FAKE_VERITY_ROOT_HASH:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
    verity_salt="${FAKE_VERITY_SALT:-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb}"
    verity_data_blocks="${FAKE_VERITY_DATA_BLOCKS:-524288}"
    printf '{"config":{"Labels":{"dev.codewire.build.profile":"%s","dev.codewire.promotable":"true","org.opencontainers.image.revision":"%s","sh.codewire.workspace-disk.verity-root-hash":"%s","sh.codewire.workspace-disk.verity-salt":"%s","sh.codewire.workspace-disk.verity-data-blocks":"%s"}}}\n' \
      "${FAKE_PROFILE:-runtime}" "$revision" "$verity_root_hash" "$verity_salt" "$verity_data_blocks"
    exit 0
  fi
  if [ -n "${FAKE_FP_REUSE_SHA:-}" ] && [[ "$reference" == *":fp-"* ]]; then
    family="$(basename "${reference%:*}")"
    if [ "${FAKE_MISSING_FP_FAMILY:-}" = "$family" ]; then
      printf 'manifest unknown\n' >&2
      exit 1
    fi
    printf '{"digest":"sha256:%s"}\n' \
      "$(printf '%s' "$reference" | sha256sum | cut -d' ' -f1)"
    exit 0
  fi
  if [ -n "${FAKE_BASELINE_SHA:-}" ] && [[ "$reference" == *":$FAKE_BASELINE_SHA" ]]; then
    family="$(basename "${reference%:*}")"
    if [ "${FAKE_MISSING_BASELINE_IMAGE:-}" = "$family" ]; then
      printf 'manifest unknown\n' >&2
      exit 1
    fi
    printf '{"digest":"sha256:%s"}\n' \
      "$(printf '%s' "$reference" | sha256sum | cut -d' ' -f1)"
    exit 0
  fi
  printf 'manifest unknown\n' >&2
  exit 1
fi
if [ "${1:-} ${2:-} ${3:-}" = 'buildx imagetools create' ]; then
  exit 0
fi
if [ "${1:-} ${2:-}" = 'buildx inspect' ]; then
  [ "${FAKE_BUILDER_DOWN:-0}" = 0 ] || { echo 'connection refused' >&2; exit 1; }
  printf 'Name: %s\nDriver: remote\nStatus: running\nPlatforms: linux/amd64, linux/amd64/v2\n' "${3:-}"
  exit 0
fi
if [ "${1:-} ${2:-} ${3:-}" = 'image inspect --format' ]; then
  case "${4:-}" in
    *dev.codewire.build.profile*) printf '%s\n' "${FAKE_PROFILE:-runtime}" ;;
    *dev.codewire.promotable*) printf '%s\n' true ;;
    *org.opencontainers.image.revision*)
      reference="${5:-}"
      family="${reference##*/}"
      family="${family%%@*}"
      family="${family#codewire-}"
      family="${family%:e2e}"
      if [ -n "${FAKE_TAG_MOVED_TO:-}" ] && [[ "$reference" == *:e2e ]]; then
        printf '%s\n' "$FAKE_TAG_MOVED_TO"
      elif [ -n "${FAKE_REVISION:-}" ]; then
        printf '%s\n' "$FAKE_REVISION"
      elif [ -n "${CARRIED_FAMILIES_FILE:-}" ] && grep -qx "$family" "$CARRIED_FAMILIES_FILE"; then
        printf '%s\n' "${FAKE_BASELINE_SHA:?}"
      else
        printf '%s\n' 0123456789abcdef0123456789abcdef01234567
      fi
      ;;
    '{{.Id}}')
      if [ -n "${FAKE_TAG_MOVED_TO:-}" ] && [[ "${5:-}" == *:e2e ]]; then
        printf '%s\n' sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
      else
        printf '%s\n' sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      fi
      ;;
    *) exit 64 ;;
  esac
fi
SH
chmod 0755 "$fixture/bin/docker"

cat >"$fixture/scripts/ci/images/build-push-image.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
name="$1"
if [ "${FAKE_FATAL_IMAGE:-}" = "$name" ]; then
  printf '%s\n' "$name" >>"${FAKE_FATAL_ATTEMPTS:?}"
  printf 'unexpected status from HEAD request to https://registry.example.invalid/v2/codewire/%s/blobs/sha256:test: 503 Service Unavailable\n' \
    "$name" >&2
  exit 1
fi
printf '%s|%s|%s|%s|%s|%s|%s\n' \
  "$name" "$CODEWIRE_EXTERNAL_BUILDX_BUILDER" \
  "$CODEWIRE_EXTERNAL_DOCKER_CONFIG" "$CODEWIRE_SCCACHE_MODE" \
  "$CODEWIRE_PROVENANCE_BUILDER_ID" "${CODEWIRE_BUILD_RUNTIME_SET:-0}" \
  "${CODEWIRE_CARGO_BUILD_JOBS:-default}" >>"$BUILD_LOG"
printf 'candidate_ref=registry.example.invalid/codewire/%s@sha256:%064d\n' \
  "$name" 0 >>"$GITHUB_OUTPUT"
printf '%s %s %s\n' "$name" "$2" "${3:-.}" >>"${CONTEXT_LOG:-/dev/null}"
# What a real build leaves in the shared cw image work.
mkdir -p "$CODEWIRE_CW_IMAGE_WORK/cw-producer.fixture/build"
printf 'built\n' >"$CODEWIRE_CW_IMAGE_WORK/cw-producer.fixture/build/$name.tar"
SH
chmod 0755 "$fixture/scripts/ci/images/build-push-image.sh"

# Every file the runtime builder shreds on exit, by path.
real_shred="$(command -v shred)"
shred_log="$work/shred.log"
cat >"$fixture/bin/shred" <<SH
#!/usr/bin/env bash
printf '%s\\n' "\$@" >>"$shred_log"
exec "$real_shred" "\$@"
SH
chmod 0755 "$fixture/bin/shred"

head_sha=0123456789abcdef0123456789abcdef01234567

# run_group GROUP OUTPUT DOCKER_LOG BUILD_LOG RUN_ID [ENV=VALUE ...]
run_group() {
  local group="$1" output="$2" docker_log="$3" build_log="$4" run_id="$5"
  shift 5
  (
    cd "$fixture"
    PATH="$fixture/bin:$PATH" \
      RUNNER_TEMP="$fixture/tmp" \
      DOCKER_LOG="$docker_log" \
      BUILD_LOG="$build_log" \
      GITHUB_SHA="$head_sha" \
      GITHUB_RUN_ID="$run_id" \
      GITHUB_RUN_ATTEMPT=3 \
      GITHUB_OUTPUT="$output" \
      CODEWIRE_SCCACHE_MODE=local \
      env "$@" \
      scripts/ci/images/build-push-runtime-images.sh "$group"
  )
}

# The runtime set builds in two halves on separate protected workers. The
# service half builds exactly dashboard, services, mesh and derp; the daemon
# half builds exactly the daemon. Neither touches the other's images.
output="$work/output"
docker_log="$work/docker.log"
build_log="$work/build.log"
run_group services "$output" "$docker_log" "$build_log" 42 2>"$work/services.stderr"
# The exit cleanup removes the builds' outputs without shredding them, shreds
# the rest, leaves nothing behind and says how long each part took.
! grep -Fq '/cw-images/' "$shred_log" || fail "the exit cleanup shredded build outputs: $(grep -F '/cw-images/' "$shred_log" | head -n 3)"
[ -s "$shred_log" ] || fail 'the exit cleanup shredded nothing, so the fixture left no credential file to prove it still does'
[ -z "$(find "$fixture/tmp" -mindepth 1 -print -quit)" ] || fail 'the exit cleanup left files in the runner temp directory'
grep -Eq '^runtime image cleanup: builder [0-9]+s, build outputs [0-9]+s, credentials [0-9]+s$' "$work/services.stderr" ||
  fail "the exit cleanup did not report its timings: $(cat "$work/services.stderr")"
[[ "$(wc -l <"$output" | tr -d ' ')" -eq 8 ]] ||
  fail "service half did not emit exactly eight runtime outputs"
[[ "$(wc -l <"$build_log" | tr -d ' ')" -eq 4 ]] ||
  fail "service half did not verify exactly four product images"
for family in dashboard derp mesh services; do
  grep -Eq "^${family}_candidate_ref=.*${family}@sha256:[0-9a-f]{64}$" "$output" ||
    fail "service half omitted exact $family output"
  grep -qx "${family}_built_from=$head_sha" "$output" ||
    fail "service half omitted the head built-from source for built $family"
done
if grep -q '^daemon' "$output" || grep -q '^daemon|' "$build_log"; then
  fail "service half built or reported the daemon"
fi

daemon_output="$work/daemon-output"
daemon_docker_log="$work/daemon-docker.log"
daemon_build_log="$work/daemon-build.log"
run_group daemon "$daemon_output" "$daemon_docker_log" "$daemon_build_log" 42
[[ "$(wc -l <"$daemon_output" | tr -d ' ')" -eq 2 ]] ||
  fail "daemon half did not emit exactly two runtime outputs"
[[ "$(cut -d'|' -f1 "$daemon_build_log")" = daemon ]] ||
  fail "daemon half did not build exactly the daemon"
[[ "$(cut -d'|' -f6 "$daemon_build_log")" = 0 ]] ||
  fail "daemon half joined the service runtime-set Bake transaction"
grep -Eq '^daemon_candidate_ref=.*daemon@sha256:[0-9a-f]{64}$' "$daemon_output" ||
  fail "daemon half omitted its exact output"
grep -qx "daemon_built_from=$head_sha" "$daemon_output" ||
  fail "daemon half omitted the head built-from source"
[[ "$(grep -Ec '^pull registry\.example\.invalid/codewire/' "$daemon_docker_log")" -eq 1 ]] ||
  fail "daemon half did not pull exactly its own candidate by digest"
daemon_builder="$(cut -d'|' -f2 "$daemon_build_log")"
[[ "$daemon_builder" =~ ^codewire-runtime-daemon-42-3-[0-9]+$ ]] ||
  fail "daemon half did not use its own runner-scoped builder"

for invalid in '' all dashboard 'services daemon'; do
  if (
    cd "$fixture"
    # shellcheck disable=SC2086 # The empty and two-word cases are the point.
    PATH="$fixture/bin:$PATH" RUNNER_TEMP="$fixture/tmp" \
      DOCKER_LOG="$work/invalid-docker.log" BUILD_LOG="$work/invalid-build.log" \
      GITHUB_SHA="$head_sha" GITHUB_OUTPUT="$work/invalid-output" \
      scripts/ci/images/build-push-runtime-images.sh $invalid
  ) >"$work/invalid.stdout" 2>"$work/invalid.stderr"; then
    fail "runtime builder accepted the group '$invalid'"
  fi
done
[[ ! -s "$work/invalid-build.log" && ! -s "$work/invalid-output" ]] ||
  fail "an invalid runtime group reached a build"

# Runtime images build the one runtime profile. A candidate labeled with any
# other profile, including the CLI's full-LTO release, is refused.
for wrong in release ci; do
  if run_group daemon "$work/profile-$wrong-output" "$work/profile-$wrong-docker.log" \
      "$work/profile-$wrong-build.log" 43 FAKE_PROFILE="$wrong" \
      >"$work/profile-$wrong.stdout" 2>"$work/profile-$wrong.stderr"; then
    fail "a $wrong-profile runtime candidate was accepted"
  fi
  grep -Fq 'did not preserve its exact release identity' "$work/profile-$wrong.stderr" ||
    fail "the $wrong-profile rejection was not attributable"
done

# A candidate built from any other source is refused too.
if run_group daemon "$work/revision-output" "$work/revision-docker.log" \
    "$work/revision-build.log" 43 FAKE_REVISION=89abcdef0123456789abcdef0123456789abcdef \
    >"$work/revision.stdout" 2>"$work/revision.stderr"; then
  fail "a candidate from another source was accepted"
fi
grep -Fq 'did not preserve its exact release identity' "$work/revision.stderr" ||
  fail "the other-source rejection was not attributable"

# Every job on a runner shares one Docker daemon and deliveries overlap, so a
# local tag names whatever another delivery tagged last. That can't fail this
# delivery's candidate (Deploy Dev 35294, 2026-11-03).
overlap_output="$work/overlap-output"
overlap_docker_log="$work/overlap-docker.log"
if ! run_group services "$overlap_output" "$overlap_docker_log" "$work/overlap-build.log" 44 \
    FAKE_TAG_MOVED_TO=89abcdef0123456789abcdef0123456789abcdef \
    >"$work/overlap.stdout" 2>"$work/overlap.stderr"; then
  cat "$work/overlap.stderr" >&2
  fail "another delivery's local tag failed this delivery's candidate"
fi
[[ "$(wc -l <"$overlap_output" | tr -d ' ')" -eq 8 ]] ||
  fail "an overlapping delivery changed this delivery's runtime outputs"
if grep -Eq '^image tag |:e2e' "$overlap_docker_log"; then
  fail "the wrapper used a local tag another delivery can move"
fi

# A failed protected build, including a registry 503, stops the wrapper at
# that image: no retry, and no later image is built.
fatal_attempts="$work/fatal-attempts"
: >"$fatal_attempts"
if run_group services "$work/fatal-output" "$work/fatal-docker.log" "$work/fatal-build.log" 44 \
    FAKE_FATAL_IMAGE=mesh FAKE_FATAL_ATTEMPTS="$fatal_attempts" \
    >"$work/fatal.stdout" 2>"$work/fatal.stderr"; then
  fail "failed protected build was accepted"
fi
[[ "$(wc -l <"$fatal_attempts" | tr -d ' ')" -eq 1 ]] ||
  fail "failed protected build was retried"
[[ "$(cut -d'|' -f1 "$work/fatal-build.log")" = services ]] ||
  fail "wrapper built another image after a failed protected build"
grep -Fq '503 Service Unavailable' "$work/fatal.stderr" ||
  fail "failed protected build was not observable"

builder="$(cut -d'|' -f2 "$build_log" | sort -u)"
[[ "$builder" =~ ^codewire-runtime-services-42-3-[0-9]+$ ]] ||
  fail "service builds did not share one bounded runner-scoped builder"
[[ "$(cut -d'|' -f3 "$build_log" | sort -u | wc -l | tr -d ' ')" -eq 1 ]] ||
  fail "service builds did not share one private Docker configuration"
[[ "$(cut -d'|' -f4 "$build_log" | sort -u)" = local ]] ||
  fail "protected wrapper did not keep sccache job-local"
[[ "$(cut -d'|' -f5 "$build_log" "$daemon_build_log" | sort -u)" = \
  'https://codewire.sh/ci/builders/protected-delivery/v1' ]] ||
  fail "protected wrapper did not bind the stable protected builder identity"
[[ "$(awk -F'|' '$1 == "services" { print $6 }' "$build_log")" = 1 ]] ||
  fail "services did not anchor the service runtime-set Bake transaction"
[[ "$(awk -F'|' '$1 != "services" { print $6 }' "$build_log" | sort -u)" = 0 ]] ||
  fail "post-build product verification attempted another runtime-set Bake"
# Both halves attach the trusted BuildKit builder over mutual TLS and start
# no BuildKit daemon of their own.
grep -Fq "buildx create --name $builder --driver remote --platform linux/amd64 --driver-opt cacert=" "$docker_log" ||
  fail "wrapper did not attach the trusted BuildKit builder"
grep -Fq 'servername=ams3-1-trusted-builder-large-0.forgejo-ci-builder.svc.cluster.local tcp://ams3-1-trusted-builder-large-0.forgejo-ci-builder.svc.cluster.local:1234' \
  "$docker_log" || fail "wrapper did not pin the trusted builder's endpoint and server name"
grep -Fq "buildx inspect $builder --bootstrap" "$docker_log" ||
  fail "wrapper did not prove the trusted builder answers before building"
# Every image on the builder bounds Cargo's jobs to its memory.
[[ "$(cut -d'|' -f7 "$build_log" "$daemon_build_log" | sort -u)" = 6 ]] ||
  fail "trusted builds did not bound Cargo's jobs to the builder's memory"
if grep -Eq 'driver docker-container|moby/buildkit' "$docker_log" "$daemon_docker_log"; then
  fail "wrapper started its own BuildKit daemon without the owner's recovery"
fi
grep -Fq "buildx rm --force $builder" "$docker_log" ||
  fail "wrapper did not forget its builder"
if find "$fixture/tmp" -mindepth 1 -print -quit | grep -q .; then
  fail "the trusted builder's client tuple survived the build"
fi

# An unreachable builder or an unreadable client certificate fails the half
# before any image builds, says how to recover, and never builds in the job.
for failure in FAKE_BUILDER_DOWN=1 FAKE_TRUSTED_CLIENT=denied; do
  if run_group daemon "$work/down-output" "$work/down-docker.log" "$work/down-build.log" 46 \
      "$failure" >"$work/down.stdout" 2>"$work/down.stderr"; then
    fail "a half built without the trusted builder ($failure)"
  fi
  [[ ! -s "$work/down-build.log" && ! -s "$work/down-output" ]] ||
    fail "a half reached a build without the trusted builder ($failure)"
  grep -Fq 'do not fall back to building in the job' "$work/down.stderr" ||
    fail "the trusted builder failure was not attributable ($failure)"
  grep -Fq 'CODEWIRE_IN_JOB_BUILD_SHA' "$work/down.stderr" ||
    fail "the trusted builder failure did not name the owner's recovery ($failure)"
  if grep -q 'driver docker-container' "$work/down-docker.log"; then
    fail "a trusted builder failure fell back to building in the job ($failure)"
  fi
  rm -f "$work/down-build.log" "$work/down-output" "$work/down-docker.log"
done

# The owner's explicit recovery builds in the job on its own pinned BuildKit
# container, and attaches no remote builder.
recovery_docker_log="$work/recovery-docker.log"
run_group daemon "$work/recovery-output" "$recovery_docker_log" "$work/recovery-build.log" 47 \
  CODEWIRE_IN_JOB_BUILD=1 >"$work/recovery.stdout" 2>"$work/recovery.stderr"
recovery_builder="$(cut -d'|' -f2 "$work/recovery-build.log")"
grep -Fq "buildx create --name $recovery_builder --driver docker-container" "$recovery_docker_log" ||
  fail "the owner's recovery did not build on the job's own BuildKit container"
grep -Fq 'provenance-add-gha=false' "$recovery_docker_log" ||
  fail "the in-job recovery may leak the Forgejo event payload into public provenance"
grep -Fq 'moby/buildkit:v0.29.0@sha256:0039c1d47e8748b5afea56f4e85f14febaf34452bd99d9552d2daa82262b5cc5' \
  "$recovery_docker_log" || fail "the in-job recovery did not pin BuildKit"
if grep -q 'driver remote' "$recovery_docker_log"; then
  fail "the in-job recovery still attached the trusted builder"
fi
grep -Fq 'owner-invoked recovery path' "$work/recovery.stderr" ||
  fail "the in-job recovery was not announced"
[[ "$(cut -d'|' -f7 "$work/recovery-build.log")" = default ]] ||
  fail "the in-job recovery imposed the trusted builder's Cargo job count"
if run_group daemon "$work/bad-recovery-output" "$work/bad-recovery-docker.log" \
    "$work/bad-recovery-build.log" 47 CODEWIRE_IN_JOB_BUILD=yes \
    >"$work/bad-recovery.stdout" 2>"$work/bad-recovery.stderr"; then
  fail "an ambiguous recovery switch was accepted"
fi
[[ "$(grep -Ec '^pull registry\.example\.invalid/codewire/' "$docker_log")" -eq 4 ]] ||
  fail "service half did not pull all four protected candidates by digest"
for family in dashboard derp mesh services; do
  grep -Eq "^image inspect --format .*image\.revision.* registry\.example\.invalid/codewire/${family}@sha256:[0-9a-f]{64}$" \
    "$docker_log" || fail "wrapper did not verify the exact $family candidate by digest"
done

if run_group services "$work/rejected-output" "$docker_log" "$build_log" 45 \
    CODEWIRE_SCCACHE_MODE=r2 >"$work/rejected.stdout" 2>"$work/rejected.stderr"; then
  fail "protected runtime wrapper accepted shared R2 credentials without a prefix"
fi
grep -Fq 'Protected runtime builds may use only the protected R2 compiler-cache prefix' \
  "$work/rejected.stderr" || fail "prefix-less shared-cache rejection was not attributable"

if run_group daemon "$work/untrusted-output" "$docker_log" "$build_log" 45 \
    CODEWIRE_SCCACHE_MODE=r2 CODEWIRE_SCCACHE_PREFIX=untrusted/codewire/v1 \
    >"$work/untrusted.stdout" 2>"$work/untrusted.stderr"; then
  fail "protected runtime wrapper accepted the untrusted R2 cache prefix"
fi
grep -Fq 'Protected runtime builds may use only the protected R2 compiler-cache prefix' \
  "$work/untrusted.stderr" || fail "untrusted-prefix rejection was not attributable"

# A protected prefix inside the untrusted bucket is writable by pull-request
# builds, so the prefix alone never admits the shared cache.
if run_group services "$work/untrusted-bucket-output" "$docker_log" "$build_log" 45 \
    CODEWIRE_SCCACHE_MODE=r2 \
    CODEWIRE_SCCACHE_PREFIX=protected/codewire/v1 \
    SCCACHE_BUCKET=example-ci-cache-untrusted \
    SCCACHE_ENDPOINT=https://r2-cache.example.invalid \
    >"$work/untrusted-bucket.stdout" 2>"$work/untrusted-bucket.stderr"; then
  fail "protected runtime wrapper accepted the untrusted R2 cache bucket"
fi
grep -Fq 'Protected runtime builds may use only the protected R2 compiler-cache bucket' \
  "$work/untrusted-bucket.stderr" || fail "untrusted-bucket rejection was not attributable"
[[ ! -s "$work/untrusted-bucket-output" ]] ||
  fail "untrusted-bucket rejection emitted runtime image outputs"
# The protected bucket is site configuration with no default: unset, an r2
# build stops and names the variable.
if run_group services "$work/no-bucket-output" "$docker_log" "$build_log" 45 \
    CODEWIRE_CI_SCCACHE_BUCKET_PROTECTED= \
    CODEWIRE_SCCACHE_MODE=r2 \
    CODEWIRE_SCCACHE_PREFIX=protected/codewire/v1 \
    SCCACHE_BUCKET=example-ci-cache-protected \
    SCCACHE_ENDPOINT=https://r2-cache.example.invalid \
    >"$work/no-bucket.stdout" 2>"$work/no-bucket.stderr"; then
  fail "protected runtime wrapper ran without the protected bucket variable"
fi
grep -Fq 'CODEWIRE_CI_SCCACHE_BUCKET_PROTECTED' "$work/no-bucket.stderr" ||
  fail "the missing protected bucket variable was not named"
[[ ! -s "$work/no-bucket-output" ]] ||
  fail "a build without the protected bucket variable emitted runtime image outputs"

for group in services daemon; do
  protected_r2_output="$work/protected-r2-$group-output"
  protected_r2_build_log="$work/protected-r2-$group-build.log"
  run_group "$group" "$protected_r2_output" "$work/protected-r2-$group-docker.log" \
    "$protected_r2_build_log" 46 \
    CODEWIRE_SCCACHE_MODE=r2 \
    CODEWIRE_SCCACHE_PREFIX=protected/codewire/v1 \
    SCCACHE_BUCKET=example-ci-cache-protected \
    SCCACHE_ENDPOINT=https://r2-cache.example.invalid
  [[ "$(cut -d'|' -f4 "$protected_r2_build_log" | sort -u)" = r2 ]] ||
    fail "protected-prefix R2 mode did not reach every $group product build"
done
[[ "$(wc -l <"$work/protected-r2-services-output" | tr -d ' ')" -eq 8 ]] ||
  fail "protected-prefix R2 build did not emit the exact service half"
[[ "$(wc -l <"$work/protected-r2-daemon-output" | tr -d ' ')" -eq 2 ]] ||
  fail "protected-prefix R2 build did not emit the exact daemon half"

# Selective rebuild: the trusted planner's per-family change context carries
# certified-unaffected images forward from the deployed baseline source while
# affected families rebuild from the exact head.
baseline_sha=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
carried_digest() {
  printf '%s' "registry.example.invalid/codewire/$1:${baseline_sha}" | sha256sum | cut -d' ' -f1
}

ui_output="$work/ui-output"
ui_docker_log="$work/ui-docker.log"
ui_build_log="$work/ui-build.log"
ui_carried="$work/ui-carried"
printf '%s\n' services mesh daemon derp >"$ui_carried"
run_group services "$ui_output" "$ui_docker_log" "$ui_build_log" 47 \
  FAKE_BASELINE_SHA="$baseline_sha" \
  CARRIED_FAMILIES_FILE="$ui_carried" \
  CODEWIRE_RUNTIME_CARRY_FORWARD=1 \
  CODEWIRE_DEPLOY_BASELINE_SHA="$baseline_sha" \
  CODEWIRE_IMAGE_STATE_DASHBOARD=affected \
  CODEWIRE_IMAGE_STATE_DERP=unaffected \
  CODEWIRE_IMAGE_STATE_SERVICES=unaffected \
  CODEWIRE_IMAGE_STATE_MESH=unaffected
[[ "$(wc -l <"$ui_build_log" | tr -d ' ')" -eq 1 ]] ||
  fail "UI-only change rebuilt a certified-unaffected image"
[[ "$(awk -F'|' '$1 == "dashboard" { print $6 }' "$ui_build_log")" = 0 ]] ||
  fail "UI-only change anchored the runtime-set Bake without a services build"
[[ "$(wc -l <"$ui_output" | tr -d ' ')" -eq 8 ]] ||
  fail "UI-only change did not emit the complete service half"
for family in services mesh derp; do
  grep -qx "${family}_candidate_ref=registry.example.invalid/codewire/${family}@sha256:$(carried_digest "$family")" \
    "$ui_output" ||
    fail "UI-only change did not carry forward the exact deployed $family digest"
  grep -qx "${family}_built_from=${baseline_sha}" "$ui_output" ||
    fail "UI-only change did not record the deployed baseline source for $family"
done
grep -qx "dashboard_built_from=${head_sha}" "$ui_output" ||
  fail "UI-only change did not record the head source for the rebuilt dashboard"
[[ "$(grep -c "imagetools create --tag registry.example.invalid/codewire/.*:${head_sha} " "$ui_docker_log")" -eq 3 ]] ||
  fail "UI-only change did not pin the new source tag on each carried digest"
[[ "$(grep -c '^login ' "$ui_docker_log")" -eq 1 ]] ||
  fail "UI-only change did not authenticate once for carry-forward resolution"
[[ "$(grep -Ec '^pull registry\.example\.invalid/codewire/' "$ui_docker_log")" -eq 4 ]] ||
  fail "UI-only change did not materialize all four service candidates locally"

ui_daemon_output="$work/ui-daemon-output"
ui_daemon_build_log="$work/ui-daemon-build.log"
run_group daemon "$ui_daemon_output" "$work/ui-daemon-docker.log" "$ui_daemon_build_log" 47 \
  FAKE_BASELINE_SHA="$baseline_sha" \
  CARRIED_FAMILIES_FILE="$ui_carried" \
  CODEWIRE_RUNTIME_CARRY_FORWARD=1 \
  CODEWIRE_DEPLOY_BASELINE_SHA="$baseline_sha" \
  CODEWIRE_IMAGE_STATE_DAEMON=unaffected
[[ ! -s "$ui_daemon_build_log" ]] ||
  fail "UI-only change rebuilt the certified-unaffected daemon"
grep -qx "daemon_candidate_ref=registry.example.invalid/codewire/daemon@sha256:$(carried_digest daemon)" \
  "$ui_daemon_output" || fail "UI-only change did not carry forward the exact deployed daemon digest"
grep -qx "daemon_built_from=${baseline_sha}" "$ui_daemon_output" ||
  fail "UI-only change did not record the deployed baseline source for the daemon"

services_output="$work/services-output"
services_docker_log="$work/services-docker.log"
services_build_log="$work/services-build.log"
services_carried="$work/services-carried"
printf '%s\n' dashboard derp daemon mesh >"$services_carried"
run_group services "$services_output" "$services_docker_log" "$services_build_log" 48 \
  FAKE_BASELINE_SHA="$baseline_sha" \
  CARRIED_FAMILIES_FILE="$services_carried" \
  CODEWIRE_RUNTIME_CARRY_FORWARD=1 \
  CODEWIRE_DEPLOY_BASELINE_SHA="$baseline_sha" \
  CODEWIRE_IMAGE_STATE_DASHBOARD=unaffected \
  CODEWIRE_IMAGE_STATE_DERP=unaffected \
  CODEWIRE_IMAGE_STATE_SERVICES=affected \
  CODEWIRE_IMAGE_STATE_MESH=unaffected
[[ "$(wc -l <"$services_build_log" | tr -d ' ')" -eq 1 ]] ||
  fail "services-input change rebuilt a certified-unaffected image"
[[ "$(awk -F'|' '$1 == "services" { print $6 }' "$services_build_log")" = 1 ]] ||
  fail "services-input change did not anchor the runtime-set Bake on services"
for family in dashboard derp mesh; do
  grep -qx "${family}_candidate_ref=registry.example.invalid/codewire/${family}@sha256:$(carried_digest "$family")" \
    "$services_output" ||
    fail "services-input change did not carry forward the exact deployed $family digest"
  grep -qx "${family}_built_from=${baseline_sha}" "$services_output" ||
    fail "services-input change did not record the deployed baseline source for $family"
done
grep -qx "services_built_from=${head_sha}" "$services_output" ||
  fail "services-input change did not rebuild services from the exact head"

gate_off_output="$work/gate-off-output"
gate_off_docker_log="$work/gate-off-docker.log"
gate_off_build_log="$work/gate-off-build.log"
run_group services "$gate_off_output" "$gate_off_docker_log" "$gate_off_build_log" 49 \
  FAKE_BASELINE_SHA="$baseline_sha" \
  CODEWIRE_RUNTIME_CARRY_FORWARD=0 \
  CODEWIRE_DEPLOY_BASELINE_SHA="$baseline_sha" \
  CODEWIRE_IMAGE_STATE_DASHBOARD=unaffected \
  CODEWIRE_IMAGE_STATE_DERP=unaffected \
  CODEWIRE_IMAGE_STATE_SERVICES=unaffected \
  CODEWIRE_IMAGE_STATE_MESH=unaffected
[[ "$(wc -l <"$gate_off_build_log" | tr -d ' ')" -eq 4 ]] ||
  fail "disabled carry-forward skipped a source build"
if grep -Eq 'imagetools (inspect|create)|^login ' "$gate_off_docker_log"; then
  fail "disabled carry-forward consulted the deployed baseline"
fi
for family in dashboard derp mesh services; do
  grep -qx "${family}_built_from=${head_sha}" "$gate_off_output" ||
    fail "disabled carry-forward did not build $family from the exact head"
done

if run_group services "$work/no-baseline-output" "$work/no-baseline-docker.log" \
    "$work/no-baseline-build.log" 50 \
    CODEWIRE_RUNTIME_CARRY_FORWARD=1 \
    CODEWIRE_IMAGE_STATE_DASHBOARD=unaffected \
    >"$work/no-baseline.stdout" 2>"$work/no-baseline.stderr"; then
  fail "carry-forward accepted a missing deployed baseline source"
fi
grep -Fq 'requires the exact planner-certified deployed baseline source SHA' \
  "$work/no-baseline.stderr" || fail "missing-baseline rejection was not attributable"

missing_output="$work/missing-output"
missing_docker_log="$work/missing-docker.log"
missing_build_log="$work/missing-build.log"
missing_carried="$work/missing-carried"
printf '%s\n' services derp >"$missing_carried"
run_group services "$missing_output" "$missing_docker_log" "$missing_build_log" 51 \
  FAKE_BASELINE_SHA="$baseline_sha" \
  FAKE_MISSING_BASELINE_IMAGE=mesh \
  CARRIED_FAMILIES_FILE="$missing_carried" \
  CODEWIRE_RUNTIME_CARRY_FORWARD=1 \
  CODEWIRE_DEPLOY_BASELINE_SHA="$baseline_sha" \
  CODEWIRE_IMAGE_STATE_DASHBOARD=affected \
  CODEWIRE_IMAGE_STATE_DERP=unaffected \
  CODEWIRE_IMAGE_STATE_SERVICES=unaffected \
  CODEWIRE_IMAGE_STATE_MESH=unaffected \
  >"$work/missing.stdout" 2>"$work/missing.stderr"
grep -Fq 'Carry-forward of mesh failed closed; rebuilding it from source' \
  "$work/missing.stderr" || fail "unresolvable baseline tag did not fail closed to a source build"
[[ "$(wc -l <"$missing_build_log" | tr -d ' ')" -eq 2 ]] ||
  fail "unresolvable baseline tag did not rebuild exactly the affected and unresolvable images"
[[ "$(awk -F'|' '{ print $6 }' "$missing_build_log" | sort -u)" = 0 ]] ||
  fail "unresolvable baseline tag anchored the Bake transaction without a services build"
grep -qx "mesh_built_from=${head_sha}" "$missing_output" ||
  fail "unresolvable baseline tag did not record the rebuilt mesh source"
grep -qx "derp_candidate_ref=registry.example.invalid/codewire/derp@sha256:$(carried_digest derp)" \
  "$missing_output" || fail "resolvable carried images did not survive an unresolvable sibling"

stateless_output="$work/stateless-output"
stateless_docker_log="$work/stateless-docker.log"
stateless_build_log="$work/stateless-build.log"
stateless_carried="$work/stateless-carried"
printf '%s\n' dashboard derp services >"$stateless_carried"
run_group services "$stateless_output" "$stateless_docker_log" "$stateless_build_log" 52 \
  FAKE_BASELINE_SHA="$baseline_sha" \
  CARRIED_FAMILIES_FILE="$stateless_carried" \
  CODEWIRE_RUNTIME_CARRY_FORWARD=1 \
  CODEWIRE_DEPLOY_BASELINE_SHA="$baseline_sha" \
  CODEWIRE_IMAGE_STATE_DASHBOARD=unaffected \
  CODEWIRE_IMAGE_STATE_DERP=unaffected \
  CODEWIRE_IMAGE_STATE_SERVICES=unaffected \
  >"$work/stateless.stdout" 2>"$work/stateless.stderr"
grep -Fq 'Runtime image mesh has no trusted planner state; building it from source' \
  "$work/stateless.stderr" || fail "missing planner state did not fail closed to a source build"
[[ "$(wc -l <"$stateless_build_log" | tr -d ' ')" -eq 1 ]] ||
  fail "missing planner state rebuilt more than the unclassified image"
grep -qx "mesh_built_from=${head_sha}" "$stateless_output" ||
  fail "missing planner state did not rebuild mesh from the exact head"

# The standard pod-runtime image (#5602) builds alone from the context
# pod-runtime-context.py assembled, which must sit inside the checkout so the
# build's provenance names this commit; anything else builds nothing.
pod_output="$work/pod-output"
pod_build_log="$work/pod-build.log"
pod_context_log="$work/pod-context.log"
mkdir "$fixture/.pod-runtime-context"
run_group pod-runtime "$pod_output" "$work/pod-docker.log" "$pod_build_log" 53 \
  CONTEXT_LOG="$pod_context_log" \
  CODEWIRE_POD_RUNTIME_CONTEXT="$fixture/.pod-runtime-context" >/dev/null 2>"$work/pod.stderr" ||
  fail "the pod-runtime group failed: $(cat "$work/pod.stderr")"
[[ "$(cat "$pod_context_log")" == "pod-runtime images/pod-runtime/Dockerfile $fixture/.pod-runtime-context" ]] ||
  fail "the pod-runtime image was not built alone from its Dockerfile and context: $(cat "$pod_context_log")"
grep -Eq '^pod-runtime_candidate_ref=registry\.example\.invalid/codewire/pod-runtime@sha256:[0-9a-f]{64}$' "$pod_output" ||
  fail 'the pod-runtime group omitted its exact candidate output'
grep -qx "pod-runtime_built_from=$head_sha" "$pod_output" ||
  fail 'the pod-runtime group omitted its built-from source'
outside="$(mktemp -d "$work/outside.XXXXXX")"
for context in '' "$outside" "$fixture/.missing-context"; do
  : >"$work/pod-refused-build.log"
  if run_group pod-runtime "$work/pod-refused-output" "$work/pod-refused-docker.log" "$work/pod-refused-build.log" 54 \
      CODEWIRE_POD_RUNTIME_CONTEXT="$context" >/dev/null 2>&1; then
    fail "the pod-runtime group built from context '$context'"
  fi
  [[ ! -s "$work/pod-refused-build.log" ]] || fail "a refused pod-runtime context reached the build: '$context'"
done

# The /dev/kvm device plugin's image (#6202) builds alone from its own
# Dockerfile, with the checkout as its context.
plugin_output="$work/plugin-output"
plugin_context_log="$work/plugin-context.log"
run_group kvm-device-plugin "$plugin_output" "$work/plugin-docker.log" "$work/plugin-build.log" 55 \
  CONTEXT_LOG="$plugin_context_log" >/dev/null 2>"$work/plugin.stderr" ||
  fail "the kvm-device-plugin group failed: $(cat "$work/plugin.stderr")"
[[ "$(cat "$plugin_context_log")" == "kvm-device-plugin deployments/docker/kvm-device-plugin.Dockerfile ." ]] ||
  fail "the device plugin image was not built alone from its Dockerfile: $(cat "$plugin_context_log")"
grep -Eq '^kvm-device-plugin_candidate_ref=registry\.example\.invalid/codewire/kvm-device-plugin@sha256:[0-9a-f]{64}$' "$plugin_output" ||
  fail 'the kvm-device-plugin group omitted its exact candidate output'
grep -qx "kvm-device-plugin_built_from=$head_sha" "$plugin_output" ||
  fail 'the kvm-device-plugin group omitted its built-from source'

# The cw-metal-worker image (#8109) builds alone from its own Dockerfile,
# with the checkout as its context.
metal_output="$work/metal-output"
metal_context_log="$work/metal-context.log"
run_group metal-worker "$metal_output" "$work/metal-docker.log" "$work/metal-build.log" 57 \
  CONTEXT_LOG="$metal_context_log" >/dev/null 2>"$work/metal.stderr" ||
  fail "the metal-worker group failed: $(cat "$work/metal.stderr")"
[[ "$(cat "$metal_context_log")" == "metal-worker deployments/docker/metal-worker.Dockerfile ." ]] ||
  fail "the metal-worker image was not built alone from its Dockerfile: $(cat "$metal_context_log")"
grep -Eq '^metal-worker_candidate_ref=registry\.example\.invalid/codewire/metal-worker@sha256:[0-9a-f]{64}$' "$metal_output" ||
  fail 'the metal-worker group omitted its exact candidate output'
grep -qx "metal-worker_built_from=$head_sha" "$metal_output" ||
  fail 'the metal-worker group omitted its built-from source'

# The standard workspace disk (#5602) builds alone from the disk directory
# the KVM runner handed back, unpacked inside the checkout; anything else
# builds nothing.
disk_output="$work/disk-output"
disk_context_log="$work/disk-context.log"
mkdir "$fixture/.workspace-disk-context"
printf '{"verity_root_hash":"%s","verity_salt":"%s","verity_data_blocks":524288}\n' \
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" >"$fixture/.workspace-disk-context/record.json"
run_group workspace-disk "$disk_output" "$work/disk-docker.log" "$work/disk-build.log" 56 \
  CONTEXT_LOG="$disk_context_log" \
  CODEWIRE_WORKSPACE_DISK_CONTEXT="$fixture/.workspace-disk-context" >/dev/null 2>"$work/disk.stderr" ||
  fail "the workspace-disk group failed: $(cat "$work/disk.stderr")"
[[ "$(cat "$disk_context_log")" == "workspace-disk images/workspace-disk/Dockerfile $fixture/.workspace-disk-context" ]] ||
  fail "the workspace disk was not built alone from its Dockerfile and context: $(cat "$disk_context_log")"
grep -Eq '^workspace-disk_candidate_ref=registry\.example\.invalid/codewire/workspace-disk@sha256:[0-9a-f]{64}$' "$disk_output" ||
  fail 'the workspace-disk group omitted its exact candidate output'
if grep -Fq 'pull ' "$work/disk-docker.log"; then
  fail 'the workspace-disk group pulled the multi-GiB disk image into local DinD instead of inspecting its OCI config remotely'
fi
grep -Fq 'buildx imagetools inspect --format {{json .Image}} registry.example.invalid/codewire/workspace-disk@sha256:' "$work/disk-docker.log" ||
  fail 'the workspace-disk group did not verify its pushed OCI config labels in Harbor'
if run_group workspace-disk "$work/disk-bad-label-output" "$work/disk-bad-label-docker.log" "$work/disk-bad-label-build.log" 58 \
    FAKE_PROFILE=debug \
    CODEWIRE_WORKSPACE_DISK_CONTEXT="$fixture/.workspace-disk-context" >/dev/null 2>&1; then
  fail 'the workspace-disk group accepted a remote image with a non-runtime profile label'
fi
for bad_verity in \
    FAKE_VERITY_ROOT_HASH=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc \
    FAKE_VERITY_SALT=dddddddddddddddddddddddddddddddd \
    FAKE_VERITY_DATA_BLOCKS=999999; do
  if run_group workspace-disk "$work/disk-bad-verity-output" "$work/disk-bad-verity-docker.log" "$work/disk-bad-verity-build.log" 59 \
      "$bad_verity" \
      CODEWIRE_WORKSPACE_DISK_CONTEXT="$fixture/.workspace-disk-context" >/dev/null 2>&1; then
    fail "the workspace-disk group accepted a remote image with mismatched verity label ($bad_verity)"
  fi
done
for context in '' "$outside" "$fixture/.missing-context"; do
  : >"$work/disk-refused-build.log"
  if run_group workspace-disk "$work/disk-refused-output" "$work/disk-refused-docker.log" "$work/disk-refused-build.log" 57 \
      CODEWIRE_WORKSPACE_DISK_CONTEXT="$context" >/dev/null 2>&1; then
    fail "the workspace-disk group built from context '$context'"
  fi
  [[ ! -s "$work/disk-refused-build.log" ]] || fail "a refused workspace disk context reached the build: '$context'"
done

# Content-hash (:fp-<fingerprint>) reuse skips BuildKit entirely even when
# planner state is unclassified (e.g. script-only commits), and fails closed
# to a source build when any family's :fp-<hash> tag or signature is missing.
fp_prior_sha="cccccccccccccccccccccccccccccccccccccccc"
fp_hash="1111111111111111111111111111111111111111111111111111111111111111"
fake_cosign="$work/fake-cosign.py"
cat >"$fake_cosign" <<PY
#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
annotations = {}
for i, a in enumerate(args):
    if a == "--annotations" and i + 1 < len(args):
        k, v = args[i + 1].split("=", 1)
        annotations[k] = v
fam = annotations.get("dev.codewire.image-family", "")
if os.environ.get("FAKE_BAD_COSIGN_FAMILY") == fam:
    sys.exit(1)
if annotations.get("dev.codewire.os-scan") == "pass":
    print(json.dumps([{
        "optional": {
            "dev.codewire.image-family": fam,
            "dev.codewire.os-scan": "pass",
            "dev.codewire.os-scan-scanner": "47a53e3035dbbd040f3249bd2ac858617a7c8fd7",
            "dev.codewire.os-scan-db-built": "2026-12-28T10:00:00Z",
        }
    }]))
    sys.exit(0)
if annotations.get("dev.codewire.verified") == "main-ci":
    print(json.dumps([{
        "optional": {
            "dev.codewire.image-family": fam,
            "dev.codewire.verified": "main-ci",
            "dev.codewire.source-sha": "${fp_prior_sha}",
            "dev.codewire.built-from-sha": "${fp_prior_sha}",
        }
    }]))
    sys.exit(0)
sys.exit(1)
PY
chmod 0755 "$fake_cosign"

fake_git="$work/fake-git.sh"
cat >"$fake_git" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
# Accept merge-base --is-ancestor for the synthetic prior commit.
if [[ "$*" == *"merge-base --is-ancestor"* ]]; then
  exit 0
fi
exec /usr/bin/git "$@"
SH
chmod 0755 "$fake_git"

fp_services_output="$work/fp-services-output"
fp_services_docker="$work/fp-services-docker.log"
fp_services_build="$work/fp-services-build.log"
: >"$fp_services_build"
run_group services "$fp_services_output" "$fp_services_docker" "$fp_services_build" 60 \
  FAKE_FP_REUSE_SHA="$fp_prior_sha" \
  FAKE_REVISION="$fp_prior_sha" \
  CODEWIRE_COSIGN_BIN="$fake_cosign" \
  GIT_BIN="$fake_git" \
  CODEWIRE_RUNTIME_CARRY_FORWARD=1 \
  CODEWIRE_DEPLOY_BASELINE_SHA="$baseline_sha" \
  CODEWIRE_IMAGE_STATE_DASHBOARD=unclassified \
  CODEWIRE_IMAGE_STATE_DERP=unclassified \
  CODEWIRE_IMAGE_STATE_SERVICES=unclassified \
  CODEWIRE_IMAGE_STATE_MESH=unclassified \
  CODEWIRE_IMAGE_FINGERPRINT_DASHBOARD="$fp_hash" \
  CODEWIRE_IMAGE_FINGERPRINT_DERP="$fp_hash" \
  CODEWIRE_IMAGE_FINGERPRINT_SERVICES="$fp_hash" \
  CODEWIRE_IMAGE_FINGERPRINT_MESH="$fp_hash" >/dev/null 2>"$work/fp-services.stderr" ||
  fail "fp-reuse services group failed: $(cat "$work/fp-services.stderr")"
[[ ! -s "$fp_services_build" ]] ||
  fail "fp-reuse services group unexpectedly ran a source build: $(cat "$fp_services_build")"
if grep -Fq 'buildx create' "$fp_services_docker"; then
  fail "fp-reuse services group attached BuildKit even though all 4 images were reused"
fi
for fam in services mesh dashboard derp; do
  grep -qx "${fam}_built_from=${fp_prior_sha}" "$fp_services_output" ||
    fail "fp-reuse did not emit ${fam}_built_from=${fp_prior_sha}"
  grep -Eq "^${fam}_candidate_ref=registry\\.example\\.invalid/codewire/${fam}@sha256:[0-9a-f]{64}$" "$fp_services_output" ||
    fail "fp-reuse did not emit ${fam}_candidate_ref"
done

# Fail closed: when daemon's Cosign verification fails, daemon rebuilds from source.
fp_daemon_output="$work/fp-daemon-output"
fp_daemon_docker="$work/fp-daemon-docker.log"
fp_daemon_build="$work/fp-daemon-build.log"
: >"$fp_daemon_build"
run_group daemon "$fp_daemon_output" "$fp_daemon_docker" "$fp_daemon_build" 61 \
  FAKE_FP_REUSE_SHA="$fp_prior_sha" \
  FAKE_BAD_COSIGN_FAMILY=daemon \
  CODEWIRE_COSIGN_BIN="$fake_cosign" \
  GIT_BIN="$fake_git" \
  CODEWIRE_RUNTIME_CARRY_FORWARD=0 \
  CODEWIRE_IMAGE_FINGERPRINT_DAEMON="$fp_hash" >/dev/null 2>"$work/fp-daemon.stderr" ||
  fail "fp-reuse fail-closed daemon rebuild failed: $(cat "$work/fp-daemon.stderr")"
[[ "$(wc -l <"$fp_daemon_build" | tr -d ' ')" -eq 1 ]] ||
  fail "unverified daemon fp tag did not fail closed to a source build"
grep -qx "daemon_built_from=$head_sha" "$fp_daemon_output" ||
  fail "fail-closed daemon rebuild did not emit head built_from"

printf '[test-build-push-runtime-images] split protected runtime build contract passed\n'
