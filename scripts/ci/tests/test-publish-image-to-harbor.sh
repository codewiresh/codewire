#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
# CI names these in Actions variables and the job context; the scripts
# require them.
export CODEWIRE_IMAGE_REGISTRY=registry.example.invalid
readonly PUBLISH="$ROOT/scripts/ci/images/publish-image-to-harbor.sh"

fail() {
  printf '[test-publish-image-to-harbor] ERROR: %s\n' "$*" >&2
  exit 1
}

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/publish-image-to-harbor.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/present"

digest="sha256:$(printf 'a%.0s' {1..64})"
other_digest="sha256:$(printf 'b%.0s' {1..64})"
source_sha="$(printf 'c%.0s' {1..40})"
harbor="registry.example.invalid/codewire"

cat >"$work/bin/harbor-fetcher" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${FAKE_FETCH_LOG:?}"
if [[ "$1" == --pull ]]; then
  printf 'robot$codewire+pull' >"$2"
  printf 'synthetic-harbor-pull-password' >"$3"
else
  printf 'robot$codewire+publisher' >"$1"
  printf 'synthetic-harbor-publisher-password' >"$2"
fi
SH
cat >"$work/bin/copy-helper" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "${HARBOR_PUBLISH_USERNAME:?}" == 'robot$codewire+publisher' ]]
[[ "$(<"${HARBOR_PUBLISH_PASSWORD_FILE:?}")" == synthetic-harbor-publisher-password ]]
printf '%s\n' "$*" >>"${FAKE_COPY_LOG:?}"
if [[ "${FAKE_PRUNE_AUTH_VOLUME:-0}" == 1 ]]; then
  rm -f "${FAKE_AUTH_MARKER:?}"
fi
[[ "${FAKE_COPY_FAILURE:-0}" != 1 ]]
SH
cat >"$work/bin/skopeo-runner" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${FAKE_SKOPEO_LOG:?}"
case "$1" in
  --check) echo SKOPEO_RUNTIME_READY ;;
  login)
    [[ "${SKOPEO_AUTH_VOLUME:?}" == fake-volume ]]
    credential="$(cat)"
    [[ "$credential" == synthetic-harbor-pull-password \
      || "$credential" == synthetic-harbor-publisher-password ]]
    [[ "${!#}" == "${CODEWIRE_IMAGE_REGISTRY:?}" ]]
    if [[ "$credential" == synthetic-harbor-pull-password ]]; then
      : >"${FAKE_AUTH_MARKER:?}"
    fi
    ;;
  inspect)
    [[ "${SKOPEO_AUTH_VOLUME:?}" == fake-volume ]]
    if [[ "${FAKE_REQUIRE_AUTH:-0}" == 1 && ! -f "${FAKE_AUTH_MARKER:?}" ]]; then
      echo 'unauthorized: unauthorized to access repository: codewire/workspace, action: pull' >&2
      exit 1
    fi
    ref="${!#}"
    ref="${ref#docker://}"
    ref_digest="${ref##*@}"
    if [[ -n "${FAKE_INSPECT_FAIL_COUNT:-}" && "${FAKE_INSPECT_FAIL_COUNT}" -gt 0 ]]; then
      count_file="${FAKE_INSPECT_COUNT_FILE:?}"
      count=0
      if [[ -f "$count_file" ]]; then
        count="$(<"$count_file")"
      fi
      count=$((count + 1))
      printf '%s\n' "$count" >"$count_file"
      if [[ "$count" -le "$FAKE_INSPECT_FAIL_COUNT" ]]; then
        printf '%s\n' "${FAKE_INSPECT_FAIL_MESSAGE:-unauthorized: transient test failure}" >&2
        exit 1
      fi
    fi
    if [[ -n "${FAKE_ABSENT:-}" && "$ref" == *"$FAKE_ABSENT"* \
        && ! -e "${FAKE_PRESENT_DIR:?}/${ref_digest}" ]]; then
      echo 'manifest unknown' >&2
      exit 1
    fi
    printf '%s\n' "${FAKE_PULL_DIGEST:-$ref_digest}"
    ;;
  copy)
    destination="${!#}"
    source="${*: -2:1}"
    [[ "$*" == *--src-no-creds* && "$source" == docker://ghcr.io/codewiresh/* ]]
    [[ "$destination" == docker://"${CODEWIRE_IMAGE_REGISTRY:?}"/codewire/*:keep-sha256-* ]]
    touch "${FAKE_PRESENT_DIR:?}/${source##*@}"
    ;;
  *) exit 64 ;;
esac
SH
cat >"$work/bin/docker" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  'volume create') printf 'fake-volume\n' ;;
  'volume rm fake-volume') printf 'removed\n' >>"${FAKE_DOCKER_LOG:?}" ;;
  *) exit 1 ;;
esac
SH
chmod +x "$work/bin/"*

export OPENBAO_HARBOR_CREDENTIAL_FETCHER="$work/bin/harbor-fetcher"
export HARBOR_COPY_HELPER="$work/bin/copy-helper"
export SKOPEO_RUNNER="$work/bin/skopeo-runner"
export DOCKER_BIN="$work/bin/docker"
export FAKE_FETCH_LOG="$work/fetch.log"
export FAKE_COPY_LOG="$work/copy.log"
export FAKE_SKOPEO_LOG="$work/skopeo.log"
export FAKE_DOCKER_LOG="$work/docker.log"
export FAKE_PRESENT_DIR="$work/present"
export FAKE_INSPECT_COUNT_FILE="$work/inspect.count"
export FAKE_AUTH_MARKER="$work/auth.present"

reset_logs() { : >"$FAKE_FETCH_LOG"; : >"$FAKE_COPY_LOG"; : >"$FAKE_SKOPEO_LOG"; : >"$FAKE_DOCKER_LOG"; rm -f "$FAKE_INSPECT_COUNT_FILE" "$FAKE_AUTH_MARKER"; }

bundle="$work/bundle.json"
python3 "$ROOT/scripts/ci/images/image-bundle.py" create --source-sha "$source_sha" --output "$bundle" \
  --candidate dashboard "$source_sha" "$harbor/dashboard@$digest" \
  --candidate derp "$source_sha" "$harbor/derp@$digest" \
  --candidate daemon "$source_sha" "$harbor/daemon@$digest" \
  --candidate services "$source_sha" "$harbor/services@$digest" \
  --candidate mesh "$source_sha" "$harbor/mesh@$digest"

reset_logs
export GITHUB_OUTPUT="$work/output"
: >"$GITHUB_OUTPUT"
"$PUBLISH" --runtime-bundle "$bundle" >"$work/runtime.out" 2>&1 ||
  { cat "$work/runtime.out" >&2; fail 'runtime bundle publication failed'; }
[[ "$(wc -l <"$FAKE_COPY_LOG")" -eq 5 ]] || fail 'runtime bundle did not confirm five source tags'
for family in dashboard derp daemon services mesh; do
  grep -qxF "$harbor/$family@$digest $harbor/$family $source_sha" "$FAKE_COPY_LOG" ||
    fail "runtime publication for $family is not the exact source-tagged Harbor image"
  grep -qxF "${family}_harbor_ref=$harbor/$family@$digest" "$GITHUB_OUTPUT" ||
    fail "runtime Harbor ref output for $family is absent"
done
[[ "$(grep -c '^inspect ' "$FAKE_SKOPEO_LOG")" -eq 5 ]] ||
  fail 'the pull-only identity did not verify all five digests'
grep -qxF -- '--pull' <(cut -d' ' -f1 "$FAKE_FETCH_LOG") ||
  fail 'the Harbor pull-only credential was not fetched'
if grep -q '^copy ' "$FAKE_SKOPEO_LOG"; then
  fail 'runtime publication imported an image instead of confirming Harbor tags'
fi
grep -qxF removed "$FAKE_DOCKER_LOG" || fail 'the pull auth volume was not removed'
if grep -rqF synthetic- "$FAKE_COPY_LOG" "$FAKE_SKOPEO_LOG" "$work/runtime.out"; then
  fail 'a registry credential reached command arguments or output'
fi

reset_logs
"$PUBLISH" --support-pair "$harbor/base@$digest" "$harbor/workspace@$digest" "$source_sha" \
  >"$work/support.out" 2>&1 || { cat "$work/support.out" >&2; fail 'support pair publication failed'; }
grep -qxF "$harbor/base@$digest $harbor/base $source_sha latest" "$FAKE_COPY_LOG" ||
  fail 'support base did not receive its source tag and latest alias'
grep -qxF "$harbor/workspace@$digest $harbor/workspace $source_sha latest" "$FAKE_COPY_LOG" ||
  fail 'support workspace did not receive its source tag and latest alias'

# An earlier main commit's pair, built for a release, gets only its own tags.
reset_logs
"$PUBLISH" --earlier-support-pair "$harbor/base@$digest" "$harbor/workspace@$digest" "$source_sha" \
  >"$work/earlier-support.out" 2>&1 ||
  { cat "$work/earlier-support.out" >&2; fail 'earlier support pair publication failed'; }
[[ "$(wc -l <"$FAKE_COPY_LOG")" -eq 2 ]] ||
  fail 'an earlier commit'"'"'s support pair did not perform two copy operations'
grep -qxF "$harbor/base@$digest $harbor/base $source_sha" "$FAKE_COPY_LOG" ||
  fail 'an earlier commit'"'"'s support base did not get its source tag'
grep -qxF "$harbor/workspace@$digest $harbor/workspace $source_sha" "$FAKE_COPY_LOG" ||
  fail 'an earlier commit'"'"'s support workspace did not get its source tag'
reset_logs
"$PUBLISH" --runtime-bundle "$bundle" v1.2.3 >"$work/runtime-release.out" 2>&1 ||
  { cat "$work/runtime-release.out" >&2; fail 'release runtime bundle publication failed'; }
[[ "$(wc -l <"$FAKE_COPY_LOG")" -eq 5 ]] ||
  fail 'release runtime bundle did not publish five images'
for family in dashboard derp daemon services mesh; do
  grep -qxF "$harbor/$family@$digest $harbor/$family $source_sha v1.2.3" "$FAKE_COPY_LOG" ||
    fail "release runtime publication for $family omitted the release tag"
done
reset_logs
"$PUBLISH" --earlier-support-pair "$harbor/base@$digest" "$harbor/workspace@$digest" "$source_sha" v1.2.3 \
  >"$work/earlier-support-release.out" 2>&1 ||
  { cat "$work/earlier-support-release.out" >&2; fail 'earlier support pair release publication failed'; }
[[ "$(wc -l <"$FAKE_COPY_LOG")" -eq 2 ]] ||
  fail 'earlier support pair release did not perform two copy operations'
grep -qxF "$harbor/base@$digest $harbor/base $source_sha v1.2.3" "$FAKE_COPY_LOG" ||
  fail 'earlier support base release omitted the release tag'
grep -qxF "$harbor/workspace@$digest $harbor/workspace $source_sha v1.2.3" "$FAKE_COPY_LOG" ||
  fail 'earlier support workspace release omitted the release tag'
if "$PUBLISH" --earlier-support-pair "$harbor/workspace@$digest" "$harbor/base@$digest" "$source_sha" \
    >"$work/earlier-swapped.out" 2>&1; then
  fail 'an earlier support pair with its images swapped was accepted'
fi

reset_logs
"$PUBLISH" --keep "$harbor/workspace@$digest" "$harbor/daemon@$digest" >"$work/keep.out" 2>&1 ||
  { cat "$work/keep.out" >&2; fail 'keep publication failed'; }
grep -qxF "$harbor/workspace@$digest $harbor/workspace keep-${digest/:/-}" "$FAKE_COPY_LOG" ||
  fail 'keep publication did not use the exact-digest keep tag'
[[ "$(grep -c '^inspect ' "$FAKE_SKOPEO_LOG")" -eq 2 ]] || fail 'keep publication did not verify both digests'

# The published workspace pin, already in Harbor, is only kept; the public
# mirror is never contacted. The daemon has no compiled-in default.
mapfile -t pinned < <(python3 "$ROOT/scripts/ci/images/workspace-image-pin.py" show harbor-image)
[[ "${#pinned[@]}" -eq 1 ]] || fail 'source does not pin the Harbor workspace default'
reset_logs
"$PUBLISH" --pinned-defaults >"$work/pinned.out" 2>&1 ||
  { cat "$work/pinned.out" >&2; fail 'pinned defaults publication failed'; }
if grep -q '^copy ' "$FAKE_SKOPEO_LOG"; then
  fail 'a pinned default already in Harbor was imported again'
fi
for ref in "${pinned[@]}"; do
  pinned_digest="${ref##*@}"
  grep -qxF "$ref ${ref%@*} keep-${pinned_digest/:/-}" "$FAKE_COPY_LOG" ||
    fail "pinned default was not kept in Harbor: $ref"
done

# A default Harbor lacks is imported once, by exact digest, from the public
# mirror without credentials, then kept and verified.
reset_logs
workspace_default="$(printf '%s\n' "${pinned[@]}" | grep '/workspace@')"
FAKE_ABSENT="${workspace_default##*@}" "$PUBLISH" --pinned-defaults >"$work/import.out" 2>&1 ||
  { cat "$work/import.out" >&2; fail 'pinned default import failed'; }
[[ "$(grep -c '^copy ' "$FAKE_SKOPEO_LOG")" -eq 1 ]] ||
  fail 'a missing pinned default was not imported exactly once'
[[ "$(grep -c '^inspect ' "$FAKE_SKOPEO_LOG")" -eq 2 ]] ||
  fail 'a deterministic manifest-unknown 404 was retried instead of failing immediately'
grep -qF "docker://ghcr.io/codewiresh/workspace@${workspace_default##*@}" "$FAKE_SKOPEO_LOG" ||
  fail 'the pinned default import did not use the exact public digest'
grep -qF 'Imported pinned default into Harbor' "$work/import.out" ||
  fail 'the pinned default import was not reported'
reset_logs
FAKE_ABSENT="${workspace_default##*@}" "$PUBLISH" --pinned-defaults >"$work/import-again.out" 2>&1 ||
  fail 'repeated pinned default publication failed'
if grep -q '^copy ' "$FAKE_SKOPEO_LOG"; then
  fail 'an imported pinned default was imported again'
fi

reset_logs
"$PUBLISH" "$harbor/confidential-probe@$digest" "$harbor/confidential-probe" "$source_sha" \
  >"$work/single.out" 2>&1 || { cat "$work/single.out" >&2; fail 'single publication failed'; }
if "$PUBLISH" "$harbor/daemon@$digest" "$harbor/services" "$source_sha" \
    >"$work/mismatch.out" 2>&1; then
  fail 'a Harbor repository for another family was accepted'
fi
if "$PUBLISH" --keep "ghcr.io/codewiresh/workspace@$digest" >"$work/bad-keep.out" 2>&1; then
  fail 'a non-Harbor keep source was accepted'
fi
if "$PUBLISH" "ghcr.io/codewiresh/daemon@$digest" \
    "$harbor/daemon" "$source_sha" >"$work/foreign-source.out" 2>&1; then
  fail 'a non-Harbor source reference was accepted'
fi

reset_logs
if FAKE_PULL_DIGEST="$other_digest" "$PUBLISH" --runtime-bundle "$bundle" >"$work/pull.out" 2>&1; then
  fail 'a digest the pull-only identity reads differently was accepted'
fi
grep -qF 'Harbor pull identity does not read the canonical digest' "$work/pull.out" ||
  fail 'pull identity mismatch was not attributable'
[[ "$(grep -c '^inspect ' "$FAKE_SKOPEO_LOG")" -eq 5 ]] ||
  fail 'a deterministic digest mismatch triggered unnecessary inspect retries'

# Transient Harbor unauthorized and 5xx errors during harbor_digest() recover
# within the bounded 3-attempt retry window.
reset_logs
HARBOR_DIGEST_RETRY_DELAY_SECONDS=0 \
FAKE_INSPECT_FAIL_COUNT=2 \
FAKE_INSPECT_FAIL_MESSAGE='unauthorized: unauthorized to access repository: codewire/workspace, action: pull' \
  "$PUBLISH" --keep "$harbor/workspace@$digest" >"$work/retry-unauth.out" 2>&1 ||
  { cat "$work/retry-unauth.out" >&2; fail 'transient unauthorized inspect failure did not recover on retry'; }
[[ "$(grep -c '^inspect ' "$FAKE_SKOPEO_LOG")" -eq 3 ]] ||
  fail 'transient unauthorized inspect failure did not retry exactly until the third attempt'
grep -qF '[harbor-digest] transient inspect failure' "$work/retry-unauth.out" ||
  fail 'transient unauthorized inspect retry was not logged'

reset_logs
HARBOR_DIGEST_RETRY_DELAY_SECONDS=0 \
FAKE_INSPECT_FAIL_COUNT=1 \
FAKE_INSPECT_FAIL_MESSAGE='received unexpected HTTP status: 503 Service Unavailable' \
  "$PUBLISH" --keep "$harbor/workspace@$digest" >"$work/retry-503.out" 2>&1 ||
  { cat "$work/retry-503.out" >&2; fail 'transient 503 inspect failure did not recover on retry'; }
[[ "$(grep -c '^inspect ' "$FAKE_SKOPEO_LOG")" -eq 2 ]] ||
  fail 'transient 503 inspect failure did not recover on the second attempt'
[[ "$(grep -c '^login ' "$FAKE_SKOPEO_LOG")" -eq 1 ]] ||
  fail 'non-auth 503 retry triggered an unnecessary skopeo login'

# If a shared runner janitor prunes the unattached pull auth volume between the
# pre-import check and post-copy verification, harbor_digest() restores
# /auth/auth.json via skopeo login before retrying and succeeds.
reset_logs
HARBOR_DIGEST_RETRY_DELAY_SECONDS=0 \
FAKE_REQUIRE_AUTH=1 \
FAKE_PRUNE_AUTH_VOLUME=1 \
  "$PUBLISH" --pinned-defaults >"$work/pruned-auth.out" 2>&1 ||
  { cat "$work/pruned-auth.out" >&2; fail 'pruned pull auth volume did not recover on retry'; }
[[ "$(grep -c '^login ' "$FAKE_SKOPEO_LOG")" -eq 2 ]] ||
  fail 'pruned pull auth volume did not re-authenticate before retrying'
[[ "$(grep -c '^inspect ' "$FAKE_SKOPEO_LOG")" -eq 3 ]] ||
  fail 'pruned pull auth volume did not perform import check, failed verify, and recovered verify'
grep -qF 'Harbor pull identity accepted:' "$work/pruned-auth.out" ||
  fail 'pruned pull auth volume recovery did not complete pull verification'

# Persistent transient errors still fail closed after 3 attempts.
reset_logs
if HARBOR_DIGEST_RETRY_DELAY_SECONDS=0 \
    FAKE_INSPECT_FAIL_COUNT=5 \
    FAKE_INSPECT_FAIL_MESSAGE='unauthorized: unauthorized to access repository: codewire/workspace, action: pull' \
    "$PUBLISH" --keep "$harbor/workspace@$digest" >"$work/retry-exhausted.out" 2>&1; then
  fail 'persistent unauthorized inspect failure was accepted'
fi
[[ "$(grep -c '^inspect ' "$FAKE_SKOPEO_LOG")" -eq 3 ]] ||
  fail 'persistent unauthorized inspect failure did not stop after 3 attempts'
grep -qF 'unauthorized: unauthorized to access repository: codewire/workspace, action: pull' \
  "$work/retry-exhausted.out" ||
  fail 'persistent unauthorized inspect failure hid the underlying registry error'

# Transient unauthorized during --pinned-defaults check recovers without
# misclassifying the error as 404 or triggering a mirror import; persistent
# unauthorized fails closed without importing.
reset_logs
HARBOR_DIGEST_RETRY_DELAY_SECONDS=0 \
FAKE_INSPECT_FAIL_COUNT=1 \
FAKE_INSPECT_FAIL_MESSAGE='unauthorized: unauthorized to access repository: codewire/workspace, action: pull' \
  "$PUBLISH" --pinned-defaults >"$work/pinned-retry.out" 2>&1 ||
  { cat "$work/pinned-retry.out" >&2; fail 'transient unauthorized during pinned-defaults check did not recover'; }
if grep -q '^copy ' "$FAKE_SKOPEO_LOG"; then
  fail 'transient unauthorized during pinned-defaults check triggered an unnecessary import'
fi
[[ "$(grep -c '^inspect ' "$FAKE_SKOPEO_LOG")" -eq 3 ]] ||
  fail 'pinned-defaults transient retry did not perform 2 import-check inspects plus 1 verification inspect'

reset_logs
if HARBOR_DIGEST_RETRY_DELAY_SECONDS=0 \
    FAKE_INSPECT_FAIL_COUNT=5 \
    FAKE_INSPECT_FAIL_MESSAGE='unauthorized: unauthorized to access repository: codewire/workspace, action: pull' \
    "$PUBLISH" --pinned-defaults >"$work/pinned-exhausted.out" 2>&1; then
  fail 'persistent unauthorized during pinned-defaults check was accepted'
fi
if grep -q '^copy ' "$FAKE_SKOPEO_LOG"; then
  fail 'persistent unauthorized during pinned-defaults check was masked as 404 and triggered an import'
fi
grep -qF 'Unable to determine whether pinned default is in Harbor' "$work/pinned-exhausted.out" ||
  fail 'persistent unauthorized during pinned-defaults check did not report fail-closed error'

reset_logs
if FAKE_COPY_FAILURE=1 "$PUBLISH" --runtime-bundle "$bundle" >"$work/copy-failure.out" 2>&1; then
  fail 'a failed Harbor tag confirmation was accepted'
fi
if grep -q '^inspect ' "$FAKE_SKOPEO_LOG"; then
  fail 'verification continued after a failed Harbor tag confirmation'
fi

# Without its configured registry host, publication refuses and names it.
if env -u CODEWIRE_IMAGE_REGISTRY "$PUBLISH" --keep "$harbor/workspace@$digest" \
    >"$work/unconfigured.out" 2>&1; then
  fail 'publication ran without a configured registry host'
fi
grep -qF 'CODEWIRE_IMAGE_REGISTRY' "$work/unconfigured.out" ||
  fail 'the unconfigured registry failure does not name CODEWIRE_IMAGE_REGISTRY'

echo '[test-publish-image-to-harbor] Harbor publication contract passed'
