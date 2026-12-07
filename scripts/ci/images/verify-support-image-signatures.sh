#!/usr/bin/env bash
# Verify Cosign signatures created by the dedicated support-image signing key
# (codewire-support) on published base and workspace image digests.
#
#   verify-support-image-signatures.sh [--require-os-scan] --base REF PUBLIC_KEY
#   verify-support-image-signatures.sh [--require-os-scan] --workspace REF PUBLIC_KEY
#   verify-support-image-signatures.sh [--require-os-scan] --pair BASE_REF WORKSPACE_REF SOURCE_SHA PUBLIC_KEY
#
# Each REF must be an exact digest reference either in Harbor
# ($CODEWIRE_IMAGE_REGISTRY/codewire/<family>@sha256:...) or on the public GHCR
# mirror (ghcr.io/codewiresh/<family>@sha256:...). Harbor references authenticate
# read-only through the pull identity; public GHCR references verify anonymously
# without registry credentials. --require-os-scan (or CODEWIRE_REQUIRE_OS_SCAN=1)
# additionally requires a valid dev.codewire.os-scan=pass signature carrying the
# pinned sealed supplychain revision and an RFC3339 UTC Grype DB build timestamp
# (#5402). This script only verifies: it never signs.
set -euo pipefail

require_os_scan=false
case "${CODEWIRE_REQUIRE_OS_SCAN:-0}" in
  0|'') ;;
  1) require_os_scan=true ;;
  *)
    echo "CODEWIRE_REQUIRE_OS_SCAN must be 0 or 1, got '${CODEWIRE_REQUIRE_OS_SCAN}'" >&2
    exit 2
    ;;
esac
if [[ "${1:-}" == --require-os-scan ]]; then
  require_os_scan=true
  shift
fi

mode=''
single_family=''
single_ref=''
base_ref=''
workspace_ref=''
source_sha=''
public_key_input=''

case "${1:-}" in
  --base|--workspace)
    [[ $# -eq 3 ]] || {
      echo 'Usage: verify-support-image-signatures.sh [--require-os-scan] --base|--workspace IMAGE_DIGEST_REF PUBLIC_KEY' >&2
      exit 2
    }
    mode=single
    single_family="${1#--}"
    single_ref="$2"
    public_key_input="$3"
    ;;
  --pair)
    [[ $# -eq 5 ]] || {
      echo 'Usage: verify-support-image-signatures.sh [--require-os-scan] --pair BASE_REF WORKSPACE_REF SOURCE_SHA PUBLIC_KEY' >&2
      exit 2
    }
    mode=pair
    base_ref="$2"
    workspace_ref="$3"
    source_sha="$4"
    public_key_input="$5"
    ;;
  *)
    echo 'Usage: verify-support-image-signatures.sh [--require-os-scan] --base|--workspace IMAGE_DIGEST_REF PUBLIC_KEY' >&2
    echo '       verify-support-image-signatures.sh [--require-os-scan] --pair BASE_REF WORKSPACE_REF SOURCE_SHA PUBLIC_KEY' >&2
    exit 2
    ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly GHCR_HOST='ghcr.io'
readonly HARBOR_HOST="${CODEWIRE_IMAGE_REGISTRY:-}"
readonly COSIGN_IMAGE="${CODEWIRE_COSIGN_IMAGE:-${HARBOR_HOST:+${HARBOR_HOST}/oci-approved/sigstore/cosign/cosign@sha256:6ca1127dc1e9ff19f3f2bfa214936813a86fbbf52919652eda49d393c888ad3c}}"
readonly EXPECTED_OS_SCAN_SUPPLYCHAIN='47a53e3035dbbd040f3249bd2ac858617a7c8fd7'

[[ -f "$public_key_input" && -r "$public_key_input" && ! -L "$public_key_input" ]] || {
  echo "Support signature public key is missing, unreadable, or a symbolic link: $public_key_input" >&2
  exit 1
}

classify_ref() {
  local family="$1" ref="$2"
  if [[ "$ref" =~ ^"$GHCR_HOST"/codewiresh/"$family"@sha256:[0-9a-f]{64}$ ]]; then
    printf 'ghcr\n'
    return 0
  fi
  if [[ -n "$HARBOR_HOST" && "$ref" =~ ^"$HARBOR_HOST"/codewire/"$family"@sha256:[0-9a-f]{64}$ ]]; then
    printf 'harbor\n'
    return 0
  fi
  echo "The $family image to verify must be an exact digest reference in Harbor or ghcr.io/codewiresh/$family" >&2
  return 1
}

needs_harbor_login=false
if [[ "$mode" == single ]]; then
  ref_kind="$(classify_ref "$single_family" "$single_ref")"
  [[ "$ref_kind" != harbor ]] || needs_harbor_login=true
else
  [[ "$source_sha" =~ ^[0-9a-f]{40}$ && "$source_sha" != 0000000000000000000000000000000000000000 ]] || {
    echo 'Support signature pair verification requires an exact Git object ID' >&2
    exit 1
  }
  base_kind="$(classify_ref base "$base_ref")"
  workspace_kind="$(classify_ref workspace "$workspace_ref")"
  if [[ "$base_kind" == harbor || "$workspace_kind" == harbor ]]; then
    needs_harbor_login=true
  fi
fi

umask 077
mkdir -p "${RUNNER_TEMP:-$ROOT/.tmp}"
work="$(mktemp -d "${RUNNER_TEMP:-$ROOT/.tmp}/codewire-support-signature-check.XXXXXX")"
docker_config="$work/docker-config"
public_key="$work/codewire-support-signing.pub"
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
install -m 0400 "$public_key_input" "$public_key"
openssl pkey -pubin -in "$public_key" -noout >/dev/null 2>&1 || {
  echo 'Support signing public key is invalid' >&2
  exit 1
}

if [[ "$needs_harbor_login" == true ]]; then
  # Verification needs only read access: use the pull identity, never the publisher.
  "${OPENBAO_HARBOR_CREDENTIAL_FETCHER:-$ROOT/scripts/ci/setup/fetch-openbao-harbor-credentials.sh}" --pull \
    "$work/harbor-username" "$work/harbor-password" >&2
  DOCKER_CONFIG="$docker_config" docker login "$HARBOR_HOST" \
    --username "$(<"$work/harbor-username")" \
    --password-stdin <"$work/harbor-password" >/dev/null
  shred -u "$work/harbor-password" 2>/dev/null || rm -f "$work/harbor-password"
else
  # Public GHCR verification uses an explicit empty Docker config so no ambient
  # credential is read.
  printf '{}\n' >"$docker_config/config.json"
  chmod 0600 "$docker_config/config.json"
fi

if [[ -n "${CODEWIRE_COSIGN_BIN:-}" ]]; then
  [[ -f "$CODEWIRE_COSIGN_BIN" && -x "$CODEWIRE_COSIGN_BIN" && ! -L "$CODEWIRE_COSIGN_BIN" ]] || {
    echo "Configured Cosign binary is missing, non-executable, or a symbolic link: $CODEWIRE_COSIGN_BIN" >&2
    exit 1
  }
  cosign_binary="$CODEWIRE_COSIGN_BIN"
else
  [[ -n "$COSIGN_IMAGE" ]] || {
    echo 'CODEWIRE_IMAGE_REGISTRY or CODEWIRE_COSIGN_BIN must be set to locate Cosign' >&2
    exit 1
  }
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
fi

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
    printf 'Support image has no valid OS-package scan pass signature (dev.codewire.os-scan=pass): family=%s ref=%s\n' \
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
    printf 'Support image OS-package scan pass signature is missing pinned scanner %s or valid db-built timestamp: family=%s ref=%s\n' \
      "$EXPECTED_OS_SCAN_SUPPLYCHAIN" "$family" "$reference" >&2
    return 1
  fi
  return 0
}

if [[ "$mode" == single ]]; then
  if ! env -u BAO_ADDR -u BAO_TOKEN DOCKER_CONFIG="$docker_config" GOMAXPROCS=2 \
      "$cosign_binary" verify \
        --key "$public_key" \
        --insecure-ignore-tlog \
        --new-bundle-format=true \
        --annotations "dev.codewire.image-family=$single_family" \
        --annotations "dev.codewire.verified=main-ci" \
        --output json \
        "$single_ref" >"$work/single.verify.json" 2>"$work/single.verify.err"; then
    echo "The $single_family image has no valid main-CI-verified support signature: $single_ref" >&2
    sed -n '1,5p' "$work/single.verify.err" >&2
    exit 1
  fi
  if [[ "$require_os_scan" == true ]]; then
    verify_os_scan_signature "$single_family" "$single_ref" || exit 1
  fi
  jq -er '[.[] | .optional["dev.codewire.source-sha"] | strings
           | select(test("^[0-9a-f]{40}$"))] | unique | select(length > 0) | .[]' \
    "$work/single.verify.json" || {
    echo "The $single_family image's signatures name no exact source: $single_ref" >&2
    exit 1
  }
  exit 0
fi

failed=()
for pair in "base	$base_ref" "workspace	$workspace_ref"; do
  family="${pair%%	*}"
  reference="${pair#*	}"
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
        printf 'Support signature and OS-package scan pass accepted: family=%s ref=%s\n' "$family" "$reference"
      else
        failed+=("$family")
      fi
    else
      printf 'Support signature accepted: family=%s ref=%s\n' "$family" "$reference"
    fi
  else
    printf 'Support image has no valid main-CI-verified signature for source %s: %s\n' \
      "$source_sha" "$reference" >&2
    sed -n '1,5p' "$work/$family.verify.err" >&2
    failed+=("$family")
  fi
done
if [[ "${#failed[@]}" -gt 0 ]]; then
  if [[ "$require_os_scan" == true ]]; then
    printf 'Refusing to accept unsigned or OS-scan-unattested support images: %s\n' "${failed[*]}" >&2
  else
    printf 'Refusing to accept unsigned support images: %s\n' "${failed[*]}" >&2
  fi
  exit 1
fi
if [[ "$require_os_scan" == true ]]; then
  echo "Every support image carries the main-CI-verified signature and OS-package scan pass for source $source_sha"
else
  echo "Every support image carries the main-CI-verified signature for source $source_sha"
fi
