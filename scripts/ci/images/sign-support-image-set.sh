#!/usr/bin/env bash
# Verify native multi-platform attestations and sign one published support
# image pair (base and workspace) using the dedicated OpenBao Transit key
# (openbao://codewire-support) and Forgejo OIDC role
# (codewire-source-support-signer). The default mode signs the Harbor
# references; --ghcr-mirror signs the public GHCR mirror copies, which never
# gate delivery.
set -euo pipefail

sign_target=delivery
if [[ "${1:-}" == --ghcr-mirror ]]; then
  sign_target=ghcr-mirror
  shift
fi
if [[ $# -ne 4 ]]; then
  echo 'Usage: sign-support-image-set.sh [--ghcr-mirror] BASE_HARBOR_REF WORKSPACE_HARBOR_REF SOURCE_SHA PUBLIC_KEY' >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
# shellcheck source=scripts/ci/images/pipeline-identity.sh
source "$ROOT/scripts/ci/images/pipeline-identity.sh"
readonly BASE_HARBOR_REF="$1"
readonly WORKSPACE_HARBOR_REF="$2"
readonly SOURCE_SHA="$3"
readonly PUBLIC_KEY_INPUT="$4"
readonly OPENBAO_ADDR="$PIPELINE_OPENBAO_ADDR"
readonly OPENBAO_ROLE='codewire-source-support-signer'
readonly OPENBAO_AUDIENCE='openbao-codewire-source-support-signer'
readonly OPENBAO_KEY='openbao://codewire-support'
readonly GHCR_HOST='ghcr.io'
readonly HARBOR_HOST="${CODEWIRE_IMAGE_REGISTRY:?set to the image registry host}"
readonly PROVENANCE_SOURCE_URL="$PIPELINE_SOURCE_URL"
readonly PROVENANCE_BUILDER_ID="$PIPELINE_BUILDER_ID"
readonly COSIGN_IMAGE="$HARBOR_HOST/oci-approved/sigstore/cosign/cosign@sha256:6ca1127dc1e9ff19f3f2bfa214936813a86fbbf52919652eda49d393c888ad3c"
readonly SIGNING_CONFIG_SOURCE="$ROOT/scripts/ci/images/cosign-private-signing-config.json"
readonly EXPECTED_PLATFORMS='["linux/amd64","linux/arm64"]'
readonly -a CURL_BOUNDS=(--connect-timeout 10 --max-time 30)

: "${GITHUB_REF:?GITHUB_REF is required}"
: "${ACTIONS_ID_TOKEN_REQUEST_URL:?Forgejo OIDC request URL is required}"
: "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:?Forgejo OIDC request token is required}"

[[ "$GITHUB_REF" == refs/heads/main ]] || {
  echo 'Support signing is restricted to canonical main' >&2
  exit 1
}
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ && "$SOURCE_SHA" != 0000000000000000000000000000000000000000 ]] || {
  echo 'Support signing requires an exact Git object ID' >&2
  exit 1
}
[[ "$BASE_HARBOR_REF" =~ ^"$HARBOR_HOST"/codewire/base@sha256:[0-9a-f]{64}$ ]] || {
  echo 'The base image to sign must be a codewire/base digest reference in Harbor' >&2
  exit 1
}
[[ "$WORKSPACE_HARBOR_REF" =~ ^"$HARBOR_HOST"/codewire/workspace@sha256:[0-9a-f]{64}$ ]] || {
  echo 'The workspace image to sign must be a codewire/workspace digest reference in Harbor' >&2
  exit 1
}
for input in "$PUBLIC_KEY_INPUT" "$SIGNING_CONFIG_SOURCE"; do
  [[ -f "$input" && -r "$input" && ! -L "$input" ]] || {
    echo "Support signing input is missing, unreadable, or a symbolic link: $input" >&2
    exit 1
  }
done

umask 077
mkdir -p "${RUNNER_TEMP:-$ROOT/.tmp}"
work="$(mktemp -d "${RUNNER_TEMP:-$ROOT/.tmp}/codewire-support-signing.XXXXXX")"
docker_config="$work/docker-config"
public_key="$work/codewire-support-signing.pub"
signing_config="$work/signing-config.json"
token_dir="$work"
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
install -m 0400 "$SIGNING_CONFIG_SOURCE" "$signing_config"
openssl pkey -pubin -in "$public_key" -noout >/dev/null 2>&1 || {
  echo 'Support signing public key is invalid' >&2
  exit 1
}
jq -e '
  .mediaType == "application/vnd.dev.sigstore.signingconfig.v0.2+json"
  and .rekorTlogConfig == {}
  and .tsaConfig == {}
  and (keys | sort) == ["mediaType", "rekorTlogConfig", "tsaConfig"]
' "$signing_config" >/dev/null || {
  echo 'Private Cosign signing configuration is invalid' >&2
  exit 1
}

refresh_openbao_token() {
  {
    printf 'header = "Authorization: bearer '
    printf '%s' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN"
    printf '"\nsilent\nshow-error\nfail\n'
  } >"$token_dir/forgejo.curl"
  chmod 0600 "$token_dir/forgejo.curl"
  curl --config "$token_dir/forgejo.curl" "${CURL_BOUNDS[@]}" \
    --output "$token_dir/forgejo-response.json" \
    "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${OPENBAO_AUDIENCE}"
  jq -er '.value | strings | select(length > 0)' \
    "$token_dir/forgejo-response.json" >"$token_dir/forgejo.jwt"
  chmod 0600 "$token_dir/forgejo.jwt"

  jq -n --arg role "$OPENBAO_ROLE" --rawfile jwt "$token_dir/forgejo.jwt" \
    '{role:$role, jwt:($jwt | rtrimstr("\n"))}' >"$token_dir/openbao-login.json"
  curl --silent --show-error --fail "${CURL_BOUNDS[@]}" \
    --header 'Content-Type: application/json' \
    --data-binary @"$token_dir/openbao-login.json" \
    --output "$token_dir/openbao-response.json" \
    "$OPENBAO_ADDR/v1/auth/forgejo-jwt/login"
  jq -er '.auth.client_token | strings | select(length > 0)' \
    "$token_dir/openbao-response.json" >"$token_dir/openbao.token"
  chmod 0600 "$token_dir/openbao.token"

  {
    printf 'header = "X-Vault-Token: '
    tr -d '\n' <"$token_dir/openbao.token"
    printf '"\nsilent\nshow-error\nfail\n'
  } >"$token_dir/openbao.curl"
  chmod 0600 "$token_dir/openbao.curl"
}

registry_login() {
  local path="$1" host="$2" secret_field="$3" name="${2%%.*}"
  curl --config "$token_dir/openbao.curl" "${CURL_BOUNDS[@]}" \
    --output "$work/$name.json" "$OPENBAO_ADDR/v1/$path"
  jq -er '.data.data.username | strings | select(length > 0)' \
    "$work/$name.json" >"$work/$name.username"
  jq -er --arg field "$secret_field" '.data.data[$field] | strings | select(length > 0)' \
    "$work/$name.json" >"$work/$name.secret"
  chmod 0600 "$work/$name.username" "$work/$name.secret"
  DOCKER_CONFIG="$docker_config" docker login "$host" \
    --username "$(<"$work/$name.username")" \
    --password-stdin <"$work/$name.secret" >/dev/null
}

refresh_openbao_token
if [[ "$sign_target" == delivery ]]; then
  registry_login platform/data/ci/codewire/harbor-publisher "$HARBOR_HOST" password
else
  registry_login platform/data/ci/codewire/ghcr-publisher "$GHCR_HOST" token
fi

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
"$cosign_binary" version >/dev/null

# Support images are multi-platform indexes (linux/amd64 and linux/arm64): both
# platforms, and only those, must carry valid BuildKit SLSA provenance for the
# exact source commit and a valid SPDX-2.3 SBOM.
verify_native_attestations() {
  local family="$1" reference="$2" provenance_output sbom_output hash
  hash="$(printf '%s' "$reference" | sha256sum | cut -d' ' -f1)"
  provenance_output="$work/${family}.${hash}.provenance.json"
  sbom_output="$work/${family}.${hash}.sbom.json"
  DOCKER_CONFIG="$docker_config" docker buildx imagetools inspect \
    --format '{{json .Provenance}}' "$reference" >"$provenance_output"
  jq -e \
    --arg builder "$PROVENANCE_BUILDER_ID" \
    --arg revision "$SOURCE_SHA" \
    --arg source "$PROVENANCE_SOURCE_URL" \
    --argjson platforms "$EXPECTED_PLATFORMS" '
      def valid_slsa:
        (.predicate // .) as $predicate
        | (if has("predicate") then
             ._type == "https://in-toto.io/Statement/v1"
             and .predicateType == "https://slsa.dev/provenance/v1"
           else true
           end)
        and ($predicate | type == "object")
        and $predicate.buildDefinition.buildType
          == "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md"
        and $predicate.runDetails.builder.id == $builder
        and $predicate.runDetails.metadata.buildkit_metadata.vcs.revision == $revision
        and $predicate.runDetails.metadata.buildkit_metadata.vcs.source == $source
        and ([($predicate.buildDefinition.internalParameters // {}) | keys[]
          | select(startswith("github_"))] | length == 0);
      type == "object" and (keys | sort) == $platforms and all(.[]; .SLSA | valid_slsa)
    ' "$provenance_output" >/dev/null || {
    echo "Support image provenance is invalid for $family in $reference" >&2
    return 1
  }
  DOCKER_CONFIG="$docker_config" docker buildx imagetools inspect \
    --format '{{json .SBOM}}' "$reference" >"$sbom_output"
  jq -e --argjson platforms "$EXPECTED_PLATFORMS" '
    def valid_spdx:
      .spdxVersion == "SPDX-2.3"
      and (.documentNamespace | type == "string" and length > 0)
      and (.packages | type == "array" and length > 0);
    type == "object" and (keys | sort) == $platforms and all(.[]; .SPDX | valid_spdx)
  ' "$sbom_output" >/dev/null || {
    echo "Support image SBOM is invalid for $family in $reference" >&2
    return 1
  }
}

run_cosign() {
  local with_openbao="$1"
  shift
  if [[ "$with_openbao" == true ]]; then
    BAO_ADDR="$OPENBAO_ADDR" \
      BAO_TOKEN="$(<"$token_dir/openbao.token")" \
      DOCKER_CONFIG="$docker_config" \
      GOMAXPROCS=2 \
      "$cosign_binary" "$@"
  else
    env -u BAO_ADDR -u BAO_TOKEN \
      DOCKER_CONFIG="$docker_config" \
      GOMAXPROCS=2 \
      "$cosign_binary" "$@"
  fi
}

verify_signature() {
  local family="$1" reference="$2"
  run_cosign false verify \
    --key "$public_key" \
    --insecure-ignore-tlog \
    --new-bundle-format=true \
    --annotations "dev.codewire.image-family=$family" \
    --annotations "dev.codewire.source-sha=$SOURCE_SHA" \
    --annotations "dev.codewire.verified=main-ci" \
    "$reference"
}

sign_reference() {
  local family="$1" reference="$2"
  if verify_signature "$family" "$reference" >/dev/null 2>&1; then
    printf 'Support signature already accepted: family=%s ref=%s\n' "$family" "$reference"
    return
  fi
  refresh_openbao_token
  run_cosign true sign --yes \
    --key "$OPENBAO_KEY" \
    --signing-config "$signing_config" \
    --new-bundle-format=true \
    --annotations "dev.codewire.image-family=$family" \
    --annotations "dev.codewire.source-sha=$SOURCE_SHA" \
    --annotations "dev.codewire.verified=main-ci" \
    "$reference" >/dev/null
  verify_signature "$family" "$reference" >/dev/null
  printf 'Support signature accepted: family=%s ref=%s\n' "$family" "$reference"
}

sign_family() {
  local family="$1" harbor_ref="$2" digest reference
  token_dir="$work/sign-$family"
  mkdir -m 0700 "$token_dir"
  digest="${harbor_ref##*@}"
  if [[ "$sign_target" == delivery ]]; then
    reference="$harbor_ref"
  else
    reference="$GHCR_HOST/codewiresh/${family}@${digest}"
  fi
  verify_native_attestations "$family" "$reference"
  sign_reference "$family" "$reference"
}

families=(base workspace)
refs=("$BASE_HARBOR_REF" "$WORKSPACE_HARBOR_REF")
pids=()
for index in "${!families[@]}"; do
  family="${families[$index]}"
  ( sign_family "$family" "${refs[$index]}" ) \
    >"$work/sign-$family.out" 2>"$work/sign-$family.err" &
  pids+=("$!")
done

failed=()
for index in "${!families[@]}"; do
  if ! wait "${pids[$index]}"; then
    failed+=("${families[$index]}")
  fi
done
for family in "${families[@]}"; do
  cat "$work/sign-$family.out"
  cat "$work/sign-$family.err" >&2
done
if [[ "${#failed[@]}" -gt 0 ]]; then
  printf 'Support signing failed for: %s\n' "${failed[*]}" >&2
  exit 1
fi

if [[ "$sign_target" == delivery ]]; then
  echo "Verified and signed the exact support image pair in Harbor for source $SOURCE_SHA"
else
  echo "Verified and signed the exact support image pair in the GHCR mirror for source $SOURCE_SHA"
fi
