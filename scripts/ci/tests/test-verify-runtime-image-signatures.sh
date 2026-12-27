#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
# CI names these in Actions variables and the job context; the scripts
# require them.
export CODEWIRE_IMAGE_REGISTRY=registry.example.invalid
readonly VERIFIER="$ROOT/scripts/ci/images/verify-runtime-image-signatures.sh"

fail() {
  printf '[test-verify-runtime-image-signatures] ERROR: %s\n' "$*" >&2
  exit 1
}

bash -n "$VERIFIER"
[[ -x "$VERIFIER" ]] || fail "verifier is not executable"

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/verify-runtime-image-signatures.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/tmp"
signatures="$work/signatures"
docker_log="$work/docker.log"
cosign_log="$work/cosign.log"
fetch_log="$work/fetch.log"
: >"$signatures"
: >"$docker_log"
: >"$cosign_log"
: >"$fetch_log"

cat >"$work/fetcher" <<'FETCH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${FETCH_LOG:?}"
[[ "${1:-}" == --pull ]]
printf '%s\n' 'robot$codewire+pull' >"$2"
printf '%s\n' 'synthetic-pull-password' >"$3"
# The real fetcher prints this on stdout; --egress's stdout stays only SHAs.
printf 'Fetched the paired Harbor pull credential into private files\n'
FETCH
chmod 0755 "$work/fetcher"

# A signature record is:
#   "REFERENCE FAMILY SOURCE_SHA VERIFIED [OS_SCAN] [SCANNER_REV] [DB_BUILT]"
# where VERIFIED is dev.codewire.verified (or "none"), and optional OS_SCAN
# fields populate dev.codewire.os-scan, dev.codewire.os-scan-scanner, and
# dev.codewire.os-scan-db-built (#5402). Cosign matches the requested
# annotations as a subset of the signed ones.
cat >"$work/fake-cosign" <<'COSIGN'
#!/usr/bin/env bash
set -euo pipefail
printf '%q ' "$@" >>"${COSIGN_LOG:?}"
printf '\n' >>"$COSIGN_LOG"
[[ "${1:-}" == verify ]] || exit 64
[[ -z "${BAO_ADDR:-}" && -z "${BAO_TOKEN:-}" ]]
[[ -f "${DOCKER_CONFIG:?}/config.json" ]]
[[ " $* " == *' --insecure-ignore-tlog '* && " $* " == *' --new-bundle-format=true '* ]]
family='' source='' verified='' os_scan=''
args=("$@")
for ((index = 0; index < ${#args[@]}; index += 1)); do
  case "${args[$index]}" in
    --annotations)
      value="${args[$((index + 1))]}"
      case "$value" in
        dev.codewire.image-family=*) family="${value#*=}" ;;
        dev.codewire.source-sha=*) source="${value#*=}" ;;
        dev.codewire.verified=*) verified="${value#*=}" ;;
        dev.codewire.os-scan=*) os_scan="${value#*=}" ;;
      esac
      ;;
  esac
done
json=false
[[ " $* " != *' --output json '* ]] || json=true
matched=()
while read -r signed_ref signed_family signed_source signed_verified signed_os_scan signed_scanner signed_db_built; do
  [[ -n "$signed_ref" ]] || continue
  [[ "$signed_ref" == "${!#}" && "$signed_family" == "$family" ]] || continue
  [[ -z "$source" || "$signed_source" == "$source" ]] || continue
  [[ -z "$verified" || "$signed_verified" == "$verified" ]] || continue
  [[ -z "$os_scan" || "${signed_os_scan:-}" == "$os_scan" ]] || continue
  matched+=("$(jq -nc \
    --arg source "$signed_source" \
    --arg os_scan "${signed_os_scan:-}" \
    --arg scanner "${signed_scanner:-}" \
    --arg db_built "${signed_db_built:-}" '
    {optional: (
      {"dev.codewire.source-sha": $source}
      + (if $os_scan != "" then {"dev.codewire.os-scan": $os_scan} else {} end)
      + (if $scanner != "" then {"dev.codewire.os-scan-scanner": $scanner} else {} end)
      + (if $db_built != "" then {"dev.codewire.os-scan-db-built": $db_built} else {} end)
    )}
  ')")
done <"$SIGNATURES"
if [[ "${#matched[@]}" -gt 0 ]]; then
  if [[ "$json" == true ]]; then
    printf '%s\n' "${matched[@]}" | jq -s .
  fi
  exit 0
fi
echo 'no matching signatures' >&2
exit 10
COSIGN
chmod 0755 "$work/fake-cosign"

cat >"$work/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
set -euo pipefail
printf '%q ' "$@" >>"${DOCKER_LOG:?}"
printf '\n' >>"$DOCKER_LOG"
case "${1:-} ${2:-}" in
  'login registry.example.invalid')
    [[ "$(cat)" == synthetic-pull-password ]]
    if [[ -n "${FAKE_LOGIN_FAIL_STATE:-}" && "${FAKE_LOGIN_FAIL_COUNT:-0}" -gt 0 ]]; then
      seen=0
      [[ ! -f "$FAKE_LOGIN_FAIL_STATE" ]] || seen="$(<"$FAKE_LOGIN_FAIL_STATE")"
      seen=$((seen + 1))
      printf '%s\n' "$seen" >"$FAKE_LOGIN_FAIL_STATE"
      if [[ "$seen" -le "$FAKE_LOGIN_FAIL_COUNT" ]]; then
        printf '%s\n' "${FAKE_LOGIN_ERROR:-Error response from daemon: Get \"https://registry.example.invalid/v2/\": read: connection reset by peer}" >&2
        exit 1
      fi
    fi
    mkdir -p "${DOCKER_CONFIG:?}"
    printf '{}\n' >"$DOCKER_CONFIG/config.json"
    ;;
  'image inspect')
    [[ "${FAKE_COSIGN_MISSING:-0}" != 1 ]] || exit 1
    printf 'sha256:%064d\n' 0
    ;;
  create\ *)
    [[ " $* " == *' --pull=never '* && "${!#}" == version ]]
    printf '%s\n' cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    ;;
  cp\ *) cp "${FAKE_COSIGN_BINARY:?}" "$3" ;;
  rm\ *) ;;
  *) printf 'unexpected docker command: %s\n' "$*" >&2; exit 1 ;;
esac
DOCKER
chmod 0755 "$work/bin/docker"

source_sha=0123456789abcdef0123456789abcdef01234567
other_sha=fedcba9876543210fedcba9876543210fedcba98
digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
public_key="$work/codewire-runtime-signing.pub"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/signing.key" >/dev/null 2>&1
openssl pkey -in "$work/signing.key" -pubout -out "$public_key" >/dev/null 2>&1
bundle="$work/bundle.json"
python3 "$ROOT/scripts/ci/images/image-bundle.py" create \
  --environment prod --source-sha "$source_sha" --output "$bundle" \
  --candidate dashboard "$source_sha" "registry.example.invalid/codewire/dashboard@$digest" \
  --candidate derp "$source_sha" "registry.example.invalid/codewire/derp@$digest" \
  --candidate daemon "$source_sha" "registry.example.invalid/codewire/daemon@$digest" \
  --candidate services "$source_sha" "registry.example.invalid/codewire/services@$digest" \
  --candidate mesh "$source_sha" "registry.example.invalid/codewire/mesh@$digest"

sign() {
  printf 'registry.example.invalid/codewire/%s@%s %s %s %s\n' "$1" "$digest" "$1" "$2" "${3:-main-ci}" >>"$signatures"
}
run_verifier() {
  PATH="$work/bin:$PATH" RUNNER_TEMP="$work/tmp" \
    DOCKER_LOG="$docker_log" COSIGN_LOG="$cosign_log" FETCH_LOG="$fetch_log" \
    SIGNATURES="$signatures" FAKE_COSIGN_BINARY="$work/fake-cosign" \
    OPENBAO_HARBOR_CREDENTIAL_FETCHER="$work/fetcher" \
    "$VERIFIER" "$bundle" "$public_key"
}

for family in dashboard derp daemon services mesh; do
  sign "$family" "$source_sha"
done
run_verifier >"$work/signed.out" 2>"$work/signed.err" || {
  cat "$work/signed.err" >&2
  fail "a completely signed set was refused"
}
[[ "$(grep -c '^Runtime signature accepted: ' "$work/signed.out")" -eq 5 ]] ||
  fail "the verifier did not accept exactly five signatures"
grep -Fq "carries the main-CI-verified delivery signature for source $source_sha" "$work/signed.out" ||
  fail "the verifier omitted its complete-set result"
[[ "$(grep -c '^verify .*--annotations dev.codewire.verified=main-ci ' "$cosign_log")" -eq 5 ]] ||
  fail "the verifier does not require main CI's verdict on every image"
[[ "$(cat "$fetch_log")" == --pull* ]] ||
  fail "the verifier did not use the read-only pull identity"
if grep -q '^sign ' "$cosign_log"; then
  fail "the verifier signed instead of only verifying"
fi
if grep -rq 'synthetic-pull-password' "$work/signed.out" "$work/signed.err" "$docker_log" "$cosign_log"; then
  fail "the verifier exposed the registry credential"
fi

# A delivery that pushed and stopped before signing leaves unsigned images.
grep -v ' services ' "$signatures" >"$signatures.tmp" && mv "$signatures.tmp" "$signatures"
if run_verifier >"$work/unsigned.out" 2>"$work/unsigned.err"; then
  fail "an unsigned image was accepted"
fi
grep -Fxq 'Refusing to reuse unsigned runtime images: services' "$work/unsigned.err" ||
  fail "an unsigned image was not refused by name"

# A signature for another source never admits this one.
sign services "$other_sha"
if run_verifier >"$work/other.out" 2>"$work/other.err"; then
  fail "a signature for another source was accepted"
fi
grep -Fq 'Refusing to reuse unsigned runtime images: services' "$work/other.err" ||
  fail "a signature for another source was not refused by name"
sign services "$source_sha"
run_verifier >/dev/null 2>&1 || fail "a re-signed set was refused"

# A set signed before Deploy Dev waited for main CI's verdict lacks
# dev.codewire.verified=main-ci, so it can never be released.
: >"$signatures"
for family in dashboard derp daemon services mesh; do
  sign "$family" "$source_sha" none
done
if run_verifier >"$work/legacy.out" 2>"$work/legacy.err"; then
  fail "a set signed before main CI verdicts was accepted"
fi
grep -Fxq 'Refusing to reuse unsigned runtime images: dashboard derp daemon services mesh' "$work/legacy.err" ||
  fail "a set without main CI's verdict was not refused by name"
grep -Fq 'has no valid main-CI-verified delivery signature' "$work/legacy.err" ||
  fail "the refusal does not say the verdict is missing"
: >"$signatures"
for family in dashboard derp daemon services mesh; do
  sign "$family" "$source_sha"
done
run_verifier >/dev/null 2>&1 || fail "a main-CI-verified set was refused"

if FAKE_COSIGN_MISSING=1 run_verifier >"$work/no-cosign.out" 2>"$work/no-cosign.err"; then
  fail "the verifier pulled or accepted an unapproved Cosign runtime"
fi
grep -Fq 'Approved Cosign image was not preloaded' "$work/no-cosign.err" ||
  fail "missing approved Cosign rejection was not attributable"
if PATH="$work/bin:$PATH" "$VERIFIER" "$bundle" >/dev/null 2>&1; then
  fail "the verifier accepted a missing public key argument"
fi

# --egress verifies one cw-egress image and prints the sources its
# main-CI-verified signatures name, for the pin proposal to check.
egress_ref="registry.example.invalid/codewire/egress@$digest"
verify_egress() {
  PATH="$work/bin:$PATH" RUNNER_TEMP="$work/tmp" \
    DOCKER_LOG="$docker_log" COSIGN_LOG="$cosign_log" FETCH_LOG="$fetch_log" \
    SIGNATURES="$signatures" FAKE_COSIGN_BINARY="$work/fake-cosign" \
    OPENBAO_HARBOR_CREDENTIAL_FETCHER="$work/fetcher" \
    "$VERIFIER" --egress "$1" "$public_key"
}
: >"$signatures"
if verify_egress "$egress_ref" >"$work/egress-none.out" 2>"$work/egress-none.err"; then
  fail 'an unsigned cw-egress image was accepted'
fi
grep -Fq 'no valid main-CI-verified signature' "$work/egress-none.err" ||
  fail 'the unsigned cw-egress refusal was not attributable'
printf '%s egress %s none\n' "$egress_ref" "$other_sha" >>"$signatures"
if verify_egress "$egress_ref" >/dev/null 2>&1; then
  fail 'a cw-egress signature without the main-CI verdict was accepted'
fi
printf '%s egress %s main-ci\n' "$egress_ref" "$source_sha" >>"$signatures"
printf '%s mesh %s main-ci\n' "$egress_ref" "$other_sha" >>"$signatures"
verify_egress "$egress_ref" >"$work/egress.out" 2>"$work/egress.err" || {
  cat "$work/egress.err" >&2
  fail 'a signed cw-egress image was refused'
}
[[ "$(cat "$work/egress.out")" == "$source_sha" ]] ||
  fail 'the verifier did not print exactly the source of the verified egress signature'
for refused in "registry.example.invalid/codewire/mesh@$digest" "registry.example.invalid/codewire/egress:$source_sha"; do
  if verify_egress "$refused" >/dev/null 2>&1; then
    fail "the egress verifier accepted $refused"
  fi
done

# --pod-runtime verifies the standard pod-runtime image (#5602) the same way:
# only a pod-runtime family signature with main CI's verdict counts, and an
# egress-family signature on the same digest does not.
pod_ref="registry.example.invalid/codewire/pod-runtime@$digest"
verify_pod() {
  PATH="$work/bin:$PATH" RUNNER_TEMP="$work/tmp" \
    DOCKER_LOG="$docker_log" COSIGN_LOG="$cosign_log" FETCH_LOG="$fetch_log" \
    SIGNATURES="$signatures" FAKE_COSIGN_BINARY="$work/fake-cosign" \
    OPENBAO_HARBOR_CREDENTIAL_FETCHER="$work/fetcher" \
    "$VERIFIER" --pod-runtime "$1" "$public_key"
}
: >"$signatures"
printf '%s egress %s main-ci\n' "$pod_ref" "$source_sha" >>"$signatures"
if verify_pod "$pod_ref" >"$work/pod-none.out" 2>"$work/pod-none.err"; then
  fail 'a pod-runtime image signed only as another family was accepted'
fi
grep -Fq 'The pod-runtime image has no valid main-CI-verified signature' "$work/pod-none.err" ||
  fail 'the unsigned pod-runtime refusal was not attributable'
printf '%s pod-runtime %s main-ci\n' "$pod_ref" "$source_sha" >>"$signatures"
verify_pod "$pod_ref" >"$work/pod.out" 2>"$work/pod.err" || {
  cat "$work/pod.err" >&2
  fail 'a signed pod-runtime image was refused'
}
[[ "$(cat "$work/pod.out")" == "$source_sha" ]] ||
  fail 'the verifier did not print exactly the source of the verified pod-runtime signature'
for refused in "registry.example.invalid/codewire/egress@$digest" "registry.example.invalid/codewire/pod-runtime:$source_sha"; do
  if verify_pod "$refused" >/dev/null 2>&1; then
    fail "the pod-runtime verifier accepted $refused"
  fi
done

# --kvm-device-plugin verifies the /dev/kvm device plugin's image (#6202) the
# same way: a pod-runtime signature on the same digest does not count.
plugin_ref="registry.example.invalid/codewire/kvm-device-plugin@$digest"
verify_plugin() {
  PATH="$work/bin:$PATH" RUNNER_TEMP="$work/tmp" \
    DOCKER_LOG="$docker_log" COSIGN_LOG="$cosign_log" FETCH_LOG="$fetch_log" \
    SIGNATURES="$signatures" FAKE_COSIGN_BINARY="$work/fake-cosign" \
    OPENBAO_HARBOR_CREDENTIAL_FETCHER="$work/fetcher" \
    "$VERIFIER" --kvm-device-plugin "$1" "$public_key"
}
: >"$signatures"
printf '%s pod-runtime %s main-ci\n' "$plugin_ref" "$source_sha" >>"$signatures"
if verify_plugin "$plugin_ref" >"$work/plugin-none.out" 2>"$work/plugin-none.err"; then
  fail 'a device plugin image signed only as another family was accepted'
fi
grep -Fq 'The kvm-device-plugin image has no valid main-CI-verified signature' "$work/plugin-none.err" ||
  fail 'the unsigned device plugin refusal was not attributable'
printf '%s kvm-device-plugin %s main-ci\n' "$plugin_ref" "$source_sha" >>"$signatures"
verify_plugin "$plugin_ref" >"$work/plugin.out" 2>"$work/plugin.err" || {
  cat "$work/plugin.err" >&2
  fail 'a signed device plugin image was refused'
}
[[ "$(cat "$work/plugin.out")" == "$source_sha" ]] ||
  fail 'the verifier did not print exactly the source of the verified device plugin signature'
for refused in "registry.example.invalid/codewire/pod-runtime@$digest" "registry.example.invalid/codewire/kvm-device-plugin:$source_sha"; do
  if verify_plugin "$refused" >/dev/null 2>&1; then
    fail "the device plugin verifier accepted $refused"
  fi
done

# --metal-worker verifies the cw-metal-worker image (#8109) the same way: a
# pod-runtime signature on the same digest does not count.
metal_ref="registry.example.invalid/codewire/metal-worker@$digest"
verify_metal() {
  PATH="$work/bin:$PATH" RUNNER_TEMP="$work/tmp" \
    DOCKER_LOG="$docker_log" COSIGN_LOG="$cosign_log" FETCH_LOG="$fetch_log" \
    SIGNATURES="$signatures" FAKE_COSIGN_BINARY="$work/fake-cosign" \
    OPENBAO_HARBOR_CREDENTIAL_FETCHER="$work/fetcher" \
    "$VERIFIER" --metal-worker "$1" "$public_key"
}
: >"$signatures"
printf '%s pod-runtime %s main-ci\n' "$metal_ref" "$source_sha" >>"$signatures"
if verify_metal "$metal_ref" >"$work/metal-none.out" 2>"$work/metal-none.err"; then
  fail 'a metal-worker image signed only as another family was accepted'
fi
grep -Fq 'The metal-worker image has no valid main-CI-verified signature' "$work/metal-none.err" ||
  fail 'the unsigned metal-worker refusal was not attributable'
printf '%s metal-worker %s main-ci\n' "$metal_ref" "$source_sha" >>"$signatures"
verify_metal "$metal_ref" >"$work/metal.out" 2>"$work/metal.err" || {
  cat "$work/metal.err" >&2
  fail 'a signed metal-worker image was refused'
}
[[ "$(cat "$work/metal.out")" == "$source_sha" ]] ||
  fail 'the verifier did not print exactly the source of the verified metal-worker signature'
for refused in "registry.example.invalid/codewire/pod-runtime@$digest" "registry.example.invalid/codewire/metal-worker:$source_sha"; do
  if verify_metal "$refused" >/dev/null 2>&1; then
    fail "the metal-worker verifier accepted $refused"
  fi
done

# --workspace-disk verifies the standard workspace disk (#5602) the
# same way: a pod-runtime signature on the same digest does not count.
disk_ref="registry.example.invalid/codewire/workspace-disk@$digest"
verify_disk() {
  PATH="$work/bin:$PATH" RUNNER_TEMP="$work/tmp" \
    DOCKER_LOG="$docker_log" COSIGN_LOG="$cosign_log" FETCH_LOG="$fetch_log" \
    SIGNATURES="$signatures" FAKE_COSIGN_BINARY="$work/fake-cosign" \
    OPENBAO_HARBOR_CREDENTIAL_FETCHER="$work/fetcher" \
    "$VERIFIER" --workspace-disk "$1" "$public_key"
}
: >"$signatures"
printf '%s pod-runtime %s main-ci\n' "$disk_ref" "$source_sha" >>"$signatures"
if verify_disk "$disk_ref" >"$work/disk-none.out" 2>"$work/disk-none.err"; then
  fail 'a workspace disk image signed only as another family was accepted'
fi
grep -Fq 'The workspace-disk image has no valid main-CI-verified signature' "$work/disk-none.err" ||
  fail 'the unsigned workspace disk refusal was not attributable'
printf '%s workspace-disk %s main-ci\n' "$disk_ref" "$source_sha" >>"$signatures"
verify_disk "$disk_ref" >"$work/disk.out" 2>"$work/disk.err" || {
  cat "$work/disk.err" >&2
  fail 'a signed workspace disk image was refused'
}
[[ "$(cat "$work/disk.out")" == "$source_sha" ]] ||
  fail 'the verifier did not print exactly the source of the verified workspace disk signature'
for refused in "registry.example.invalid/codewire/pod-runtime@$digest" "registry.example.invalid/codewire/workspace-disk:$source_sha"; do
  if verify_disk "$refused" >/dev/null 2>&1; then
    fail "the workspace disk verifier accepted $refused"
  fi
done

# --require-os-scan / CODEWIRE_REQUIRE_OS_SCAN=1 (#5402): every verified bundle
# or single-image digest must carry dev.codewire.os-scan=pass with the pinned
# scanner revision and a valid RFC3339 UTC db-built timestamp.
pinned_scanner=47a53e3035dbbd040f3249bd2ac858617a7c8fd7
db_built=2026-12-06T06:20:04Z
run_verifier_os_scan() {
  PATH="$work/bin:$PATH" RUNNER_TEMP="$work/tmp" \
    DOCKER_LOG="$docker_log" COSIGN_LOG="$cosign_log" FETCH_LOG="$fetch_log" \
    SIGNATURES="$signatures" FAKE_COSIGN_BINARY="$work/fake-cosign" \
    OPENBAO_HARBOR_CREDENTIAL_FETCHER="$work/fetcher" \
    "$VERIFIER" "$@"
}

# Bundle with delivery signatures only (no os-scan=pass) must be refused.
: >"$signatures"
for family in dashboard derp daemon services mesh; do
  sign "$family" "$source_sha"
done
if run_verifier_os_scan --require-os-scan "$bundle" "$public_key" >"$work/os-missing.out" 2>"$work/os-missing.err"; then
  fail 'a runtime bundle without dev.codewire.os-scan=pass was accepted under --require-os-scan'
fi
grep -Fq 'Refusing to reuse unsigned or OS-scan-unattested runtime images' "$work/os-missing.err" ||
  fail 'the missing OS-scan pass refusal was not attributable'

# Adding valid os-scan=pass on 4 of 5 families still refuses the 5th.
for family in dashboard derp daemon services; do
  printf 'registry.example.invalid/codewire/%s@%s %s %s none pass %s %s\n' \
    "$family" "$digest" "$family" "$source_sha" "$pinned_scanner" "$db_built" >>"$signatures"
done
if run_verifier_os_scan --require-os-scan "$bundle" "$public_key" >/dev/null 2>"$work/os-partial.err"; then
  fail 'a runtime bundle with one unattested family passed --require-os-scan'
fi
grep -Fq 'mesh' "$work/os-partial.err" || fail 'partial OS-scan refusal did not name mesh'

# Wrong scanner revision on mesh is still refused.
printf 'registry.example.invalid/codewire/mesh@%s mesh %s none pass %s %s\n' \
  "$digest" "$source_sha" "0000000000000000000000000000000000000000" "$db_built" >>"$signatures"
if run_verifier_os_scan --require-os-scan "$bundle" "$public_key" >/dev/null 2>"$work/os-bad-scanner.err"; then
  fail 'a runtime image attested by an unpinned scanner passed --require-os-scan'
fi

# Valid os-scan=pass on mesh makes the whole bundle pass under both flag and env.
printf 'registry.example.invalid/codewire/mesh@%s mesh %s none pass %s %s\n' \
  "$digest" "$source_sha" "$pinned_scanner" "$db_built" >>"$signatures"
run_verifier_os_scan --require-os-scan "$bundle" "$public_key" >"$work/os-ok.out" 2>"$work/os-ok.err" || {
  cat "$work/os-ok.err" >&2
  fail 'a completely attested runtime bundle failed --require-os-scan'
}
grep -Fq 'OS-package scan pass for source' "$work/os-ok.out" ||
  fail 'bundle verifier omitted OS-package scan pass result'
CODEWIRE_REQUIRE_OS_SCAN=1 run_verifier_os_scan "$bundle" "$public_key" >/dev/null 2>&1 ||
  fail 'CODEWIRE_REQUIRE_OS_SCAN=1 failed on a completely attested bundle'

# Single-image egress verification with --require-os-scan / CODEWIRE_REQUIRE_OS_SCAN=1.
egress_ref="registry.example.invalid/codewire/egress@$digest"
: >"$signatures"
printf '%s egress %s main-ci\n' "$egress_ref" "$source_sha" >>"$signatures"
if run_verifier_os_scan --require-os-scan --egress "$egress_ref" "$public_key" >/dev/null 2>&1; then
  fail 'an egress image without dev.codewire.os-scan=pass passed --require-os-scan'
fi
printf '%s egress %s none pass %s %s\n' "$egress_ref" "$source_sha" "$pinned_scanner" "$db_built" >>"$signatures"
egress_out="$(CODEWIRE_REQUIRE_OS_SCAN=1 run_verifier_os_scan --egress "$egress_ref" "$public_key")" ||
  fail 'an egress image with valid delivery + OS-scan pass failed CODEWIRE_REQUIRE_OS_SCAN=1'
[[ "$egress_out" == "$source_sha" ]] ||
  fail "single-image --require-os-scan polluted stdout: $egress_out"

# --require-os-scan refuses FROM-scratch workspace-disk and invalid env values.
if run_verifier_os_scan --require-os-scan --workspace-disk "$disk_ref" "$public_key" >/dev/null 2>&1; then
  fail '--require-os-scan accepted workspace-disk'
fi
if CODEWIRE_REQUIRE_OS_SCAN=maybe run_verifier_os_scan "$bundle" "$public_key" >/dev/null 2>&1; then
  fail 'invalid CODEWIRE_REQUIRE_OS_SCAN value was accepted'
fi

# Bounded transient-network retry on docker login (For #3013):
# - transient TCP reset / TLS timeout / 5xx recover within 3 attempts;
# - single-image stdout stays clean (only source SHA) and password never leaks;
# - exhausted transient errors fail closed after 3 attempts;
# - auth/credential errors and non-transient errors fail fast on attempt 1.
: >"$signatures"
printf '%s kvm-device-plugin %s main-ci\n' "$plugin_ref" "$source_sha" >>"$signatures"

# 1) Two transient connection resets recover on attempt 3 for --kvm-device-plugin.
: >"$docker_log"
login_state="$work/login-reset.state"
rm -f "$login_state"
CODEWIRE_REGISTRY_LOGIN_RETRY_DELAY_SECONDS=0 \
  FAKE_LOGIN_FAIL_STATE="$login_state" \
  FAKE_LOGIN_FAIL_COUNT=2 \
  FAKE_LOGIN_ERROR='Error response from daemon: Get "https://registry.example.invalid/v2/": read tcp 10.0.0.1:41234->10.0.0.2:443: read: connection reset by peer' \
  verify_plugin "$plugin_ref" >"$work/login-reset.out" 2>"$work/login-reset.err" || {
  cat "$work/login-reset.err" >&2
  fail 'transient connection reset on docker login did not recover on retry'
}
[[ "$(cat "$work/login-reset.out")" == "$source_sha" ]] ||
  fail "retry logging polluted --kvm-device-plugin stdout: $(cat "$work/login-reset.out")"
[[ "$(grep -c '^login ' "$docker_log")" -eq 3 ]] ||
  fail "expected 3 docker login attempts on 2 transient resets, got $(grep -c '^login ' "$docker_log")"
[[ "$(grep -Fc '[registry-login] transient network failure for registry.example.invalid' "$work/login-reset.err")" -eq 2 ]] ||
  fail 'transient login retries were not logged to stderr'
if grep -rq 'synthetic-pull-password' "$work/login-reset.out" "$work/login-reset.err"; then
  fail 'transient login retry exposed the registry credential'
fi

# 2) Transient TLS handshake timeout and HTTP 503 recover on retry.
for transient_err in \
  'Error response from daemon: Get "https://registry.example.invalid/v2/": net/http: TLS handshake timeout' \
  'Error response from daemon: login attempt to https://registry.example.invalid/v2/ failed with status: 503 Service Unavailable'; do
  : >"$docker_log"
  rm -f "$login_state"
  CODEWIRE_REGISTRY_LOGIN_RETRY_DELAY_SECONDS=0 \
    FAKE_LOGIN_FAIL_STATE="$login_state" \
    FAKE_LOGIN_FAIL_COUNT=1 \
    FAKE_LOGIN_ERROR="$transient_err" \
    verify_plugin "$plugin_ref" >"$work/login-transient.out" 2>"$work/login-transient.err" || {
    cat "$work/login-transient.err" >&2
    fail "transient login error did not recover: $transient_err"
  }
  [[ "$(grep -c '^login ' "$docker_log")" -eq 2 ]] ||
    fail "expected 2 docker login attempts for transient error ($transient_err), got $(grep -c '^login ' "$docker_log")"
done

# 3) Persistent transient errors fail closed after 3 bounded attempts.
: >"$docker_log"
rm -f "$login_state"
if CODEWIRE_REGISTRY_LOGIN_RETRY_DELAY_SECONDS=0 \
    FAKE_LOGIN_FAIL_STATE="$login_state" \
    FAKE_LOGIN_FAIL_COUNT=5 \
    FAKE_LOGIN_ERROR='Error response from daemon: Get "https://registry.example.invalid/v2/": read: connection reset by peer' \
    verify_plugin "$plugin_ref" >"$work/login-exhausted.out" 2>"$work/login-exhausted.err"; then
  fail 'exhausted transient docker login failures unexpectedly succeeded'
fi
[[ "$(grep -c '^login ' "$docker_log")" -eq 3 ]] ||
  fail "exhausted transient login did not stop at 3 attempts: $(grep -c '^login ' "$docker_log")"
grep -Fq '[registry-login] class=transient-exhausted host=registry.example.invalid attempts=3' "$work/login-exhausted.err" ||
  fail 'exhausted transient login did not log transient-exhausted marker'

# 4) Auth/credential errors and non-transient daemon errors fail fast on attempt 1.
for fast_fail_err in \
  'Error response from daemon: login attempt to https://registry.example.invalid/v2/ failed with status: 401 Unauthorized' \
  'Error response from daemon: Get "https://registry.example.invalid/v2/": unauthorized: authentication required' \
  'Error response from daemon: login attempt to https://registry.example.invalid/v2/ failed with status: 403 Forbidden' \
  'Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?'; do
  : >"$docker_log"
  rm -f "$login_state"
  if CODEWIRE_REGISTRY_LOGIN_RETRY_DELAY_SECONDS=0 \
      FAKE_LOGIN_FAIL_STATE="$login_state" \
      FAKE_LOGIN_FAIL_COUNT=5 \
      FAKE_LOGIN_ERROR="$fast_fail_err" \
      verify_plugin "$plugin_ref" >"$work/login-fastfail.out" 2>"$work/login-fastfail.err"; then
    fail "non-transient login error unexpectedly succeeded: $fast_fail_err"
  fi
  [[ "$(grep -c '^login ' "$docker_log")" -eq 1 ]] ||
    fail "non-transient login error was retried ($fast_fail_err): $(grep -c '^login ' "$docker_log") attempts"
  if grep -Fq '[registry-login] transient network failure' "$work/login-fastfail.err"; then
    fail "non-transient login error logged transient retry ($fast_fail_err)"
  fi
done

# 5) Invalid retry delay value fails with exit 2.
set +e
CODEWIRE_REGISTRY_LOGIN_RETRY_DELAY_SECONDS=abc verify_plugin "$plugin_ref" >/dev/null 2>&1
bad_delay_status=$?
set -e
[[ "$bad_delay_status" -eq 2 ]] ||
  fail "invalid CODEWIRE_REGISTRY_LOGIN_RETRY_DELAY_SECONDS exited with $bad_delay_status, expected 2"

printf '[test-verify-runtime-image-signatures] Production signature reuse contract passed\n'
