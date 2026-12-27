#!/usr/bin/env bash
# Require the protected Dev delivery's Cosign signature on every image of one
# exact runtime bundle before Production reuses it.
#
#   verify-runtime-image-signatures.sh IMAGE_BUNDLE PUBLIC_KEY
#
# Production never builds a runtime image: it reuses the source-SHA images the
# protected Dev delivery built and signed. A Dev build can push images and then
# stop before signing (a failed or superseded delivery), so provenance and SBOM
# alone do not prove an image completed delivery. Each image must carry a valid
# signature from the non-exportable codewire-runtime key that binds its image
# family, the bundle's exact source SHA and main CI's verdict
# (dev.codewire.verified=main-ci, #2892). Sets signed before Deploy Dev waited
# for that verdict lack it and are refused: a release candidate must be a
# commit Dev delivered since. This only verifies: it never signs.
set -euo pipefail

# --egress verifies one cw-egress image, which is in no ImageBundle: a valid
# main-CI-verified signature with its family, and it prints the source SHA
# each such signature names, for the caller to check against main
# (private-docs designs/hosted-egress.md, "The image and its deployment").
# --pod-runtime verifies the standard pod-runtime image (#5602), and
# --kvm-device-plugin the /dev/kvm device plugin's image (#6202) and
# --workspace-disk the standard workspace disk (#5602), the same way.
# --require-os-scan (or CODEWIRE_REQUIRE_OS_SCAN=1) additionally requires a
# valid Cosign signature carrying dev.codewire.os-scan=pass, the pinned sealed
# supplychain scanner revision, and a valid Grype DB build timestamp on every
# verified digest (#5402).
require_os_scan=false
case "${CODEWIRE_REQUIRE_OS_SCAN:-0}" in
  0|'') ;;
  1) require_os_scan=true ;;
  *)
    echo "CODEWIRE_REQUIRE_OS_SCAN must be 0 or 1, got '${CODEWIRE_REQUIRE_OS_SCAN}'" >&2
    exit 2
    ;;
esac
registry_login_retry_delay="${CODEWIRE_REGISTRY_LOGIN_RETRY_DELAY_SECONDS:-1}"
[[ "$registry_login_retry_delay" =~ ^[0-9]{1,3}$ ]] || {
  echo 'CODEWIRE_REGISTRY_LOGIN_RETRY_DELAY_SECONDS must be 0-999' >&2
  exit 2
}
if [[ "${1:-}" == --require-os-scan ]]; then
  require_os_scan=true
  shift
fi
single_ref=''
single_family=''
if [[ "${1:-}" == --egress || "${1:-}" == --pod-runtime || "${1:-}" == --kvm-device-plugin || "${1:-}" == --metal-worker || "${1:-}" == --trustee-custody || "${1:-}" == --workspace-disk ]]; then
  single_family="${1#--}"
  single_ref="${2:-}"
  shift 2 || true
  set -- "$single_ref" "$@"
fi
if [[ $# -ne 2 ]]; then
  echo 'Usage: verify-runtime-image-signatures.sh [--require-os-scan] IMAGE_BUNDLE PUBLIC_KEY' >&2
  echo '       verify-runtime-image-signatures.sh [--require-os-scan] --egress HARBOR_EGRESS_REF PUBLIC_KEY' >&2
  echo '       verify-runtime-image-signatures.sh [--require-os-scan] --pod-runtime HARBOR_POD_RUNTIME_REF PUBLIC_KEY' >&2
  echo '       verify-runtime-image-signatures.sh [--require-os-scan] --kvm-device-plugin HARBOR_KVM_DEVICE_PLUGIN_REF PUBLIC_KEY' >&2
  echo '       verify-runtime-image-signatures.sh [--require-os-scan] --metal-worker HARBOR_METAL_WORKER_REF PUBLIC_KEY' >&2
  echo '       verify-runtime-image-signatures.sh [--require-os-scan] --trustee-custody HARBOR_TRUSTEE_CUSTODY_REF PUBLIC_KEY' >&2
  echo '       verify-runtime-image-signatures.sh --workspace-disk HARBOR_WORKSPACE_DISK_REF PUBLIC_KEY' >&2
  exit 2
fi
if [[ "$require_os_scan" == true && "$single_family" == workspace-disk ]]; then
  echo 'OS-package scan verification does not apply to FROM-scratch workspace-disk images' >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly BUNDLE_INPUT="$1"
readonly PUBLIC_KEY_INPUT="$2"
readonly HARBOR_HOST="${CODEWIRE_IMAGE_REGISTRY:?set to the image registry host}"
readonly COSIGN_IMAGE="$HARBOR_HOST/oci-approved/sigstore/cosign/cosign@sha256:6ca1127dc1e9ff19f3f2bfa214936813a86fbbf52919652eda49d393c888ad3c"
readonly EXPECTED_OS_SCAN_SUPPLYCHAIN='47a53e3035dbbd040f3249bd2ac858617a7c8fd7'
readonly ref_pattern="^${HARBOR_HOST//./\\.}/codewire/(dashboard|derp|daemon|services|mesh)@sha256:[0-9a-f]{64}\$"

inputs=("$PUBLIC_KEY_INPUT")
[[ -n "$single_ref" ]] || inputs+=("$BUNDLE_INPUT")
for input in "${inputs[@]}"; do
  [[ -f "$input" && -r "$input" && ! -L "$input" ]] || {
    echo "Runtime signature input is missing, unreadable, or a symbolic link: $input" >&2
    exit 1
  }
done

umask 077
mkdir -p "${RUNNER_TEMP:-$ROOT/.tmp}"
work="$(mktemp -d "${RUNNER_TEMP:-$ROOT/.tmp}/codewire-runtime-signature-check.XXXXXX")"
docker_config="$work/docker-config"
bundle="$work/image-bundle.json"
public_key="$work/codewire-runtime-signing.pub"
cosign_binary="$work/cosign"
cosign_container=''

cleanup() {
  if [[ -n "$cosign_container" ]]; then
    docker rm -f "$cosign_container" >/dev/null 2>&1 || true
  fi
  find "$work" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -m 0700 "$docker_config"
install -m 0400 "$PUBLIC_KEY_INPUT" "$public_key"
openssl pkey -pubin -in "$public_key" -noout >/dev/null 2>&1 || {
  echo 'Runtime signing public key is invalid' >&2
  exit 1
}
if [[ -n "$single_ref" ]]; then
  [[ "$single_ref" =~ ^"$HARBOR_HOST"/codewire/"$single_family"@sha256:[0-9a-f]{64}$ ]] || {
    echo "The $single_family image to verify must be a codewire/$single_family digest reference in Harbor" >&2
    exit 1
  }
else
  install -m 0400 "$BUNDLE_INPUT" "$bundle"
  python3 "$ROOT/scripts/ci/images/image-bundle.py" validate "$bundle"
  source_sha="$(jq -er '.source.sha' "$bundle")"
  [[ "$source_sha" =~ ^[0-9a-f]{40}$ && "$source_sha" != 0000000000000000000000000000000000000000 ]] || {
    echo 'Runtime image bundle has no exact source SHA' >&2
    exit 1
  }
  entries="$(jq -r '.images[] | [.family, .ref] | @tsv' "$bundle")"
  [[ "$(wc -l <<<"$entries")" -eq 5 ]] || {
    echo 'Runtime image bundle must name exactly five images' >&2
    exit 1
  }
fi

registry_login_auth_error() {
  grep -Eqi \
    '(unauthorized|authorization failed|failed to authorize|authentication required|incorrect username or password|invalid username or password|access denied|status[^[:cntrl:]]*40[13]|http[[:space:]]+40[13])' \
    "$1"
}

registry_login_transient_error() {
  if registry_login_auth_error "$1"; then
    return 1
  fi
  grep -Eqi \
    '(connection reset by peer|tls handshake timeout|i/o timeout|connection timed out|context deadline exceeded|unexpected eof|: eof([^a-z0-9]|$)|broken pipe|dial (tcp|udp)[^[:cntrl:]]*(i/o timeout|connection refused|network is unreachable)|connection refused|temporary failure in name resolution|no such host|server misbehaving|status[^[:cntrl:]]*(429|5[0-9]{2})|http[[:space:]]+(429|5[0-9]{2})|too many requests|internal server error|bad gateway|service unavailable|gateway timeout)' \
    "$1"
}

registry_login_host() {
  local registry_host="$1" username_file="$2" password_file="$3"
  local login_error attempt registry_username wait_seconds
  local max_attempts=3
  for ((attempt = 1; attempt <= max_attempts; attempt++)); do
    login_error="$(mktemp "$work/login-error.XXXXXX")"
    registry_username="$(<"$username_file")"
    [[ -n "$registry_username" && "$registry_username" != *$'\n'* ]] || {
      echo 'Registry username is malformed' >&2
      return 1
    }
    if DOCKER_CONFIG="$docker_config" docker login "$registry_host" \
      --username "$registry_username" \
      --password-stdin <"$password_file" \
      >/dev/null 2>"$login_error"; then
      return 0
    fi
    if registry_login_transient_error "$login_error"; then
      if [ "$attempt" -lt "$max_attempts" ]; then
        wait_seconds=$((registry_login_retry_delay << (attempt - 1)))
        printf '[registry-login] transient network failure for %s; retrying in %ds (attempt %d/%d)\n' \
          "$registry_host" "$wait_seconds" "$((attempt + 1))" "$max_attempts" >&2
        if [ "$wait_seconds" -gt 0 ]; then
          sleep "$wait_seconds"
        fi
        continue
      fi
      printf '[registry-login] class=transient-exhausted host=%s attempts=%d\n' \
        "$registry_host" "$max_attempts" >&2
    fi
    echo "Unable to authenticate to registry $registry_host" >&2
    sed -n '1,20p' "$login_error" >&2
    return 1
  done
}

# Verification needs only read access: use the pull identity every deployment
# uses, never the publisher.
# Its progress line goes to stderr, so --egress and --pod-runtime print only source SHAs.
"${OPENBAO_HARBOR_CREDENTIAL_FETCHER:-$ROOT/scripts/ci/setup/fetch-openbao-harbor-credentials.sh}" --pull \
  "$work/harbor-username" "$work/harbor-password" >&2
registry_login_host "$HARBOR_HOST" "$work/harbor-username" "$work/harbor-password"
shred -u "$work/harbor-password" 2>/dev/null || rm -f "$work/harbor-password"

docker image inspect --format '{{.Id}}' "$COSIGN_IMAGE" >/dev/null 2>&1 || {
  echo 'Approved Cosign image was not preloaded by protected infrastructure' >&2
  exit 1
}
cosign_container="$(docker create --pull=never "$COSIGN_IMAGE" version)"
[[ "$cosign_container" =~ ^[a-f0-9]{12,64}$ ]] || {
  echo 'Approved Cosign extraction container has an invalid identity' >&2
  exit 1
}
docker cp "$cosign_container:/ko-app/cosign" "$cosign_binary"
docker rm -f "$cosign_container" >/dev/null
cosign_container=''
[[ -f "$cosign_binary" && ! -L "$cosign_binary" && -s "$cosign_binary" ]] || {
  echo 'Approved Cosign binary could not be extracted from the preloaded image' >&2
  exit 1
}
chmod 0500 "$cosign_binary"

verify_os_scan_signature() {
  local family="$1" reference="$2"
  local out="$work/$family.os-scan.json" err="$work/$family.os-scan.err"
  if ! env -u BAO_ADDR -u BAO_TOKEN DOCKER_CONFIG="$docker_config" GOMAXPROCS=2 \
      "$cosign_binary" verify \
        --key "$public_key" \
        --insecure-ignore-tlog \
        --new-bundle-format=true \
        --annotations "dev.codewire.image-family=$family" \
        --annotations "dev.codewire.os-scan=pass" \
        --output json \
        "$reference" >"$out" 2>"$err"; then
    printf 'Image has no valid OS-package scan pass signature (dev.codewire.os-scan=pass): family=%s ref=%s\n' \
      "$family" "$reference" >&2
    sed -n '1,5p' "$err" >&2
    return 1
  fi
  if ! jq -e --arg scanner "$EXPECTED_OS_SCAN_SUPPLYCHAIN" '
    any(.[];
      (.optional["dev.codewire.os-scan"] == "pass")
      and (.optional["dev.codewire.os-scan-scanner"] == $scanner)
      and ((.optional["dev.codewire.os-scan-db-built"] // "") | type == "string"
        and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|\\+00:00)$"))
    )
  ' "$out" >/dev/null; then
    printf 'Image OS-package scan pass signature is missing pinned scanner %s or valid db-built timestamp: family=%s ref=%s\n' \
      "$EXPECTED_OS_SCAN_SUPPLYCHAIN" "$family" "$reference" >&2
    return 1
  fi
  return 0
}

if [[ -n "$single_ref" ]]; then
  display="$single_family"
  [[ "$single_family" != egress ]] || display=cw-egress
  if ! env -u BAO_ADDR -u BAO_TOKEN DOCKER_CONFIG="$docker_config" GOMAXPROCS=2 \
      "$cosign_binary" verify \
        --key "$public_key" \
        --insecure-ignore-tlog \
        --new-bundle-format=true \
        --annotations "dev.codewire.image-family=$single_family" \
        --annotations "dev.codewire.verified=main-ci" \
        --output json \
        "$single_ref" >"$work/single.verify.json" 2>"$work/single.verify.err"; then
    echo "The $display image has no valid main-CI-verified signature: $single_ref" >&2
    sed -n '1,5p' "$work/single.verify.err" >&2
    exit 1
  fi
  if [[ "$require_os_scan" == true ]]; then
    verify_os_scan_signature "$single_family" "$single_ref" || exit 1
  fi
  # Each verified signature names the source it was built from; the caller
  # accepts the image only for one of those that main contains.
  jq -er '[.[] | .optional["dev.codewire.source-sha"] | strings
           | select(test("^[0-9a-f]{40}$"))] | unique | select(length > 0) | .[]' \
    "$work/single.verify.json" || {
    echo "The $display image's signatures name no exact source: $single_ref" >&2
    exit 1
  }
  exit 0
fi

failed=()
while IFS=$'\t' read -r family reference; do
  if [[ ! "$reference" =~ $ref_pattern || "${BASH_REMATCH[1]}" != "$family" ]]; then
    echo "Runtime image reference is not an exact Harbor digest for $family" >&2
    exit 1
  fi
  if env -u BAO_ADDR -u BAO_TOKEN DOCKER_CONFIG="$docker_config" GOMAXPROCS=2 \
      "$cosign_binary" verify \
        --key "$public_key" \
        --insecure-ignore-tlog \
        --new-bundle-format=true \
        --annotations "dev.codewire.image-family=$family" \
        --annotations "dev.codewire.source-sha=$source_sha" \
        --annotations "dev.codewire.verified=main-ci" \
        "$reference" >/dev/null 2>"$work/$family.verify.err"; then
    if [[ "$require_os_scan" == true ]]; then
      if verify_os_scan_signature "$family" "$reference"; then
        printf 'Runtime signature and OS-package scan pass accepted: family=%s ref=%s\n' "$family" "$reference"
      else
        failed+=("$family")
      fi
    else
      printf 'Runtime signature accepted: family=%s ref=%s\n' "$family" "$reference"
    fi
  else
    printf 'Runtime image has no valid main-CI-verified delivery signature for source %s: %s\n' \
      "$source_sha" "$reference" >&2
    sed -n '1,5p' "$work/$family.verify.err" >&2
    failed+=("$family")
  fi
done <<<"$entries"
if [[ "${#failed[@]}" -gt 0 ]]; then
  if [[ "$require_os_scan" == true ]]; then
    printf 'Refusing to reuse unsigned or OS-scan-unattested runtime images: %s\n' "${failed[*]}" >&2
  else
    printf 'Refusing to reuse unsigned runtime images: %s\n' "${failed[*]}" >&2
  fi
  exit 1
fi
if [[ "$require_os_scan" == true ]]; then
  echo "Every runtime image carries the main-CI-verified delivery signature and OS-package scan pass for source $source_sha"
else
  echo "Every runtime image carries the main-CI-verified delivery signature for source $source_sha"
fi
