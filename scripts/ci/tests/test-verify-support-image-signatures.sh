#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
export CODEWIRE_IMAGE_REGISTRY=registry.example.invalid
readonly VERIFIER="$ROOT/scripts/ci/images/verify-support-image-signatures.sh"

fail() {
  printf '[test-verify-support-image-signatures] ERROR: %s\n' "$*" >&2
  exit 1
}

bash -n "$VERIFIER"
[[ -x "$VERIFIER" ]] || fail 'verifier is not executable'

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/verify-support-image-signatures.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/tmp"
signatures="$work/signatures"
os_scan_signatures="$work/os-scan-signatures"
docker_log="$work/docker.log"
cosign_log="$work/cosign.log"
fetch_log="$work/fetch.log"
: >"$signatures"
: >"$os_scan_signatures"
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
printf 'Fetched the paired Harbor pull credential into private files\n'
FETCH
chmod 0755 "$work/fetcher"

cat >"$work/fake-cosign" <<'COSIGN'
#!/usr/bin/env bash
set -euo pipefail
printf '%q ' "$@" >>"${COSIGN_LOG:?}"
printf '\n' >>"${COSIGN_LOG}"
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
if [[ -n "$os_scan" ]]; then
  matched_json=()
  while read -r signed_ref signed_family signed_status signed_scanner signed_db_built; do
    [[ -n "$signed_ref" ]] || continue
    [[ "$signed_ref" == "${!#}" && "$signed_family" == "$family" && "$signed_status" == "$os_scan" ]] || continue
    matched_json+=("$(jq -cn \
      --arg status "$signed_status" \
      --arg scanner "$signed_scanner" \
      --arg db_built "$signed_db_built" \
      '{optional: {"dev.codewire.os-scan": $status, "dev.codewire.os-scan-scanner": $scanner, "dev.codewire.os-scan-db-built": $db_built}}')")
  done <"${OS_SCAN_SIGNATURES:-/dev/null}"
  if [[ "${#matched_json[@]}" -gt 0 ]]; then
    if [[ "$json" == true ]]; then
      printf '%s\n' "${matched_json[@]}" | jq -s .
    fi
    exit 0
  fi
  echo 'no matching os-scan signatures' >&2
  exit 10
fi
matched=()
while read -r signed_ref signed_family signed_source signed_verified; do
  [[ "$signed_ref" == "${!#}" && "$signed_family" == "$family" ]] || continue
  [[ -z "$source" || "$signed_source" == "$source" ]] || continue
  [[ -z "$verified" || "$signed_verified" == "$verified" ]] || continue
  matched+=("$signed_source")
done <"$SIGNATURES"
if [[ "${#matched[@]}" -gt 0 ]]; then
  if [[ "$json" == true ]]; then
    printf '%s\n' "${matched[@]}" | jq -R '{optional: {"dev.codewire.source-sha": .}}' | jq -s .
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
printf '\n' >>"${DOCKER_LOG}"
case "${1:-} ${2:-}" in
  'login registry.example.invalid')
    [[ "$(cat)" == synthetic-pull-password ]]
    mkdir -p "${DOCKER_CONFIG:?}"
    printf '{"auths":{"registry.example.invalid":{}}}\n' >"$DOCKER_CONFIG/config.json"
    ;;
  'image inspect')
    [[ "${FAKE_COSIGN_MISSING:-0}" != 1 ]] || exit 1
    printf 'sha256:%064d\n' 0
    ;;
  create\ *)
    [[ " $* " == *' --pull=never '* && "${!#}" == version ]]
    printf '%s\n' bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    ;;
  cp\ *)
    cp "${FAKE_COSIGN:?}" "$3"
    ;;
  rm\ *)
    ;;
  *)
    printf 'unexpected docker command: %s\n' "$*" >&2
    exit 1
    ;;
esac
DOCKER
chmod 0755 "$work/bin/docker"

openssl ecparam -name prime256v1 -genkey -noout -out "$work/priv.pem" 2>/dev/null
openssl pkey -in "$work/priv.pem" -pubout -out "$work/support.pub" 2>/dev/null
rm -f "$work/priv.pem"
public_key="$work/support.pub"

source_sha='1111111111111111111111111111111111111111'
other_sha='2222222222222222222222222222222222222222'
base_digest="sha256:$(printf 'a%.0s' {1..64})"
ws_digest="sha256:$(printf 'b%.0s' {1..64})"
harbor_base="registry.example.invalid/codewire/base@${base_digest}"
harbor_ws="registry.example.invalid/codewire/workspace@${ws_digest}"
ghcr_base="ghcr.io/codewiresh/base@${base_digest}"
ghcr_ws="ghcr.io/codewiresh/workspace@${ws_digest}"

run_verifier() {
  PATH="$work/bin:$PATH" \
    RUNNER_TEMP="$work/tmp" \
    BAO_ADDR='https://should-be-stripped.example.invalid' \
    BAO_TOKEN='should-be-stripped' \
    OPENBAO_HARBOR_CREDENTIAL_FETCHER="$work/fetcher" \
    DOCKER_LOG="$docker_log" \
    COSIGN_LOG="$cosign_log" \
    FETCH_LOG="$fetch_log" \
    SIGNATURES="$signatures" \
    OS_SCAN_SIGNATURES="$os_scan_signatures" \
    FAKE_COSIGN="$work/fake-cosign" \
    "$VERIFIER" "$@"
}

# 1. Harbor --workspace and --pair use read-only pull credentials and return signed SHAs.
printf '%s %s %s %s\n' \
  "$harbor_base" base "$source_sha" main-ci \
  "$harbor_ws" workspace "$source_sha" main-ci \
  "$harbor_ws" workspace "$other_sha" main-ci \
  "$ghcr_base" base "$source_sha" main-ci \
  "$ghcr_ws" workspace "$source_sha" main-ci \
  >"$signatures"

out="$(run_verifier --workspace "$harbor_ws" "$public_key")" || fail 'Harbor workspace verify failed'
[[ "$out" == "$(printf '%s\n%s' "$source_sha" "$other_sha")" ]] || fail "unexpected Harbor workspace sources: $out"
[[ "$(wc -l <"$fetch_log")" -eq 1 ]] || fail 'expected one Harbor pull credential fetch'

pair_out="$(run_verifier --pair "$harbor_base" "$harbor_ws" "$source_sha" "$public_key")" || fail 'Harbor pair verify failed'
grep -Fq "Every support image carries the main-CI-verified signature for source $source_sha" <<<"$pair_out" ||
  fail "unexpected pair output: $pair_out"

# 2. Public GHCR --workspace, --base, and --pair verify anonymously with ZERO credential fetches.
: >"$fetch_log"
: >"$docker_log"
ghcr_out="$(CODEWIRE_COSIGN_BIN="$work/fake-cosign" run_verifier --workspace "$ghcr_ws" "$public_key")" ||
  fail 'GHCR workspace verify failed'
[[ "$ghcr_out" == "$source_sha" ]] || fail "unexpected GHCR workspace source: $ghcr_out"
[[ ! -s "$fetch_log" ]] || fail "GHCR verify fetched Harbor credentials: $(cat "$fetch_log")"
! grep -Fq 'login ' "$docker_log" || fail "GHCR verify ran docker login: $(cat "$docker_log")"

ghcr_pair_out="$(CODEWIRE_COSIGN_BIN="$work/fake-cosign" run_verifier --pair "$ghcr_base" "$ghcr_ws" "$source_sha" "$public_key")" ||
  fail 'GHCR pair verify failed'
grep -Fq "Every support image carries the main-CI-verified signature for source $source_sha" <<<"$ghcr_pair_out" ||
  fail "unexpected GHCR pair output: $ghcr_pair_out"
[[ ! -s "$fetch_log" ]] || fail 'GHCR pair verify fetched Harbor credentials'

# 3. Negative cases must fail closed.
refuse() {
  local name="$1" expected="$2"
  shift 2
  set +e
  "$@" >"$work/$name.out" 2>"$work/$name.err"
  local rc=$?
  set -e
  [[ "$rc" -ne 0 ]] || fail "$name unexpectedly succeeded"
  grep -Fq -- "$expected" "$work/$name.err" ||
    fail "$name did not report $expected: $(cat "$work/$name.err")"
}

# Unsigned image refused.
: >"$signatures"
refuse unsigned-ws 'no valid main-CI-verified support signature' \
  run_verifier --workspace "$harbor_ws" "$public_key"
refuse unsigned-pair 'Refusing to accept unsigned support images: base workspace' \
  run_verifier --pair "$harbor_base" "$harbor_ws" "$source_sha" "$public_key"

# Wrong family or missing main-ci annotation refused.
printf '%s %s %s %s\n' \
  "$harbor_ws" base "$source_sha" main-ci \
  "$harbor_base" base "$source_sha" none \
  >"$signatures"
refuse wrong-family 'no valid main-CI-verified support signature' \
  run_verifier --workspace "$harbor_ws" "$public_key"
refuse not-main-ci 'no valid main-CI-verified support signature' \
  run_verifier --base "$harbor_base" "$public_key"

# Non-40-hex source annotation refused.
printf '%s %s %s %s\n' "$harbor_ws" workspace 'not-a-sha' main-ci >"$signatures"
refuse invalid-source-annotation 'name no exact source' \
  run_verifier --workspace "$harbor_ws" "$public_key"

# Wrong repository/tag ref and symlink key refused.
refuse tagged-ref 'exact digest reference' \
  run_verifier --workspace 'ghcr.io/codewiresh/workspace:latest' "$public_key"
refuse wrong-repo 'exact digest reference' \
  run_verifier --workspace "ghcr.io/other/workspace@${ws_digest}" "$public_key"
ln -s "$public_key" "$work/key.link"
refuse symlink-key 'symbolic link' \
  run_verifier --workspace "$ghcr_ws" "$work/key.link"

# 4. --require-os-scan / CODEWIRE_REQUIRE_OS_SCAN=1 enforcement on single and pair modes.
readonly pinned_scanner='47a53e3035dbbd040f3249bd2ac858617a7c8fd7'
readonly valid_db_built='2026-12-06T06:00:00Z'
printf '%s %s %s %s\n' \
  "$harbor_base" base "$source_sha" main-ci \
  "$harbor_ws" workspace "$source_sha" main-ci \
  "$ghcr_base" base "$source_sha" main-ci \
  "$ghcr_ws" workspace "$source_sha" main-ci \
  >"$signatures"
: >"$os_scan_signatures"

refuse missing-os-scan-single 'no valid OS-package scan pass signature' \
  run_verifier --require-os-scan --workspace "$harbor_ws" "$public_key"
CODEWIRE_REQUIRE_OS_SCAN=1 refuse missing-os-scan-env 'no valid OS-package scan pass signature' \
  run_verifier --workspace "$harbor_ws" "$public_key"
refuse missing-os-scan-pair 'unsigned or OS-scan-unattested support images: base workspace' \
  run_verifier --require-os-scan --pair "$harbor_base" "$harbor_ws" "$source_sha" "$public_key"
CODEWIRE_REQUIRE_OS_SCAN=yes refuse bad-os-scan-env 'CODEWIRE_REQUIRE_OS_SCAN must be 0 or 1' \
  run_verifier --workspace "$harbor_ws" "$public_key"

# Unpinned scanner revision or malformed db-built timestamp is refused.
printf '%s %s %s %s %s\n' \
  "$ghcr_ws" workspace pass '0000000000000000000000000000000000000000' "$valid_db_built" \
  >"$os_scan_signatures"
CODEWIRE_COSIGN_BIN="$work/fake-cosign" refuse unpinned-os-scan-scanner 'missing pinned scanner' \
  run_verifier --require-os-scan --workspace "$ghcr_ws" "$public_key"

printf '%s %s %s %s %s\n' \
  "$ghcr_ws" workspace pass "$pinned_scanner" 'not-a-timestamp' \
  >"$os_scan_signatures"
CODEWIRE_COSIGN_BIN="$work/fake-cosign" refuse bad-os-scan-timestamp 'missing pinned scanner' \
  run_verifier --require-os-scan --workspace "$ghcr_ws" "$public_key"

# Valid OS-scan pass signatures pass on single (GHCR + Harbor) and pair modes.
printf '%s %s %s %s %s\n' \
  "$harbor_base" base pass "$pinned_scanner" "$valid_db_built" \
  "$harbor_ws" workspace pass "$pinned_scanner" "$valid_db_built" \
  "$ghcr_base" base pass "$pinned_scanner" "$valid_db_built" \
  "$ghcr_ws" workspace pass "$pinned_scanner" "$valid_db_built" \
  >"$os_scan_signatures"

os_single_out="$(CODEWIRE_COSIGN_BIN="$work/fake-cosign" run_verifier --require-os-scan --workspace "$ghcr_ws" "$public_key")" ||
  fail 'GHCR --require-os-scan --workspace failed'
[[ "$os_single_out" == "$source_sha" ]] || fail "unexpected --require-os-scan single output: $os_single_out"

os_pair_out="$(CODEWIRE_REQUIRE_OS_SCAN=1 run_verifier --pair "$harbor_base" "$harbor_ws" "$source_sha" "$public_key")" ||
  fail 'Harbor CODEWIRE_REQUIRE_OS_SCAN=1 --pair failed'
grep -Fq "Every support image carries the main-CI-verified signature and OS-package scan pass for source $source_sha" <<<"$os_pair_out" ||
  fail "unexpected OS-scan pair output: $os_pair_out"

printf '[test-verify-support-image-signatures] Support image signature verification contract passed\n'
