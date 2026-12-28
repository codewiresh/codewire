#!/usr/bin/env bash
# Verify and sign one complete protected runtime image set. The required mode
# signs the Harbor references the build pushed and every deployment pulls;
# --ghcr-mirror separately signs the public GHCR copies, which never gate
# delivery.
#
# Deploy Dev signs only after main CI's verdict verified the exact commit
# (#2892), so every signature carries dev.codewire.verified=main-ci and the
# verifying ci.yaml run (CODEWIRE_MAIN_CI_RUN); deploy-prod requires the
# former. Without that run this signs nothing.
set -euo pipefail

# --egress signs one cw-egress image, which Dev delivery builds and signs but
# never delivers, so it is in no ImageBundle (private-docs
# designs/hosted-egress.md, "The image and its deployment"). It takes the
# Harbor reference by digest and signs it exactly as a runtime family.
# --pod-runtime signs the standard pod-runtime image (#5602) the same way: Dev
# delivery builds and signs it, and a deployment pins it by digest.
# --kvm-device-plugin signs the /dev/kvm device plugin's image (#6202) the
# same way, and --workspace-disk the standard workspace disk (#5602), which
# the KVM runner builds and this publisher signs.
# --os-scan-pass signs one published Harbor digest that passed the OS-package
# vulnerability scan (#5402) with dev.codewire.os-scan=pass, the pinned sealed
# scanner revision, and the Grype database build timestamp from its verified
# pass receipt JSON.
sign_target=delivery
single_ref=''
single_family=''
os_scan_receipt=''
if [[ "${1:-}" == --ghcr-mirror ]]; then
  sign_target=ghcr-mirror
  shift
elif [[ "${1:-}" == --os-scan-pass ]]; then
  sign_target=os-scan-pass
  if [[ $# -ne 5 ]]; then
    echo 'Usage: sign-runtime-image-set.sh --os-scan-pass FAMILY HARBOR_REF PASS_RECEIPT PUBLIC_KEY' >&2
    exit 2
  fi
  single_family="$2"
  single_ref="$3"
  os_scan_receipt="$4"
  set -- "$single_ref" "$5"
elif [[ "${1:-}" == --release-manifest ]]; then
  sign_target=release-manifest
  single_family=release-manifest
  single_ref="${2:-}"
  shift 2 || true
  set -- "$single_ref" "$@"
elif [[ "${1:-}" == --egress || "${1:-}" == --pod-runtime || "${1:-}" == --kvm-device-plugin || "${1:-}" == --metal-worker || "${1:-}" == --trustee-custody || "${1:-}" == --workspace-disk ]]; then
  sign_target=single
  single_family="${1#--}"
  single_ref="${2:-}"
  shift 2 || true
  set -- "$single_ref" "$@"
fi
if [[ $# -ne 2 ]]; then
  echo 'Usage: sign-runtime-image-set.sh [--ghcr-mirror] IMAGE_BUNDLE PUBLIC_KEY' >&2
  echo '       sign-runtime-image-set.sh --egress HARBOR_EGRESS_REF PUBLIC_KEY' >&2
  echo '       sign-runtime-image-set.sh --pod-runtime HARBOR_POD_RUNTIME_REF PUBLIC_KEY' >&2
  echo '       sign-runtime-image-set.sh --kvm-device-plugin HARBOR_KVM_DEVICE_PLUGIN_REF PUBLIC_KEY' >&2
  echo '       sign-runtime-image-set.sh --metal-worker HARBOR_METAL_WORKER_REF PUBLIC_KEY' >&2
  echo '       sign-runtime-image-set.sh --trustee-custody HARBOR_TRUSTEE_CUSTODY_REF PUBLIC_KEY' >&2
  echo '       sign-runtime-image-set.sh --workspace-disk HARBOR_WORKSPACE_DISK_REF PUBLIC_KEY' >&2
  echo '       sign-runtime-image-set.sh --release-manifest HARBOR_RELEASE_MANIFEST_REF PUBLIC_KEY' >&2
  echo '       sign-runtime-image-set.sh --os-scan-pass FAMILY HARBOR_REF PASS_RECEIPT PUBLIC_KEY' >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
# shellcheck source=scripts/ci/images/pipeline-identity.sh
source "$ROOT/scripts/ci/images/pipeline-identity.sh"
readonly BUNDLE_INPUT="$1"
readonly PUBLIC_KEY_INPUT="$2"
readonly OPENBAO_ADDR="$PIPELINE_OPENBAO_ADDR"
readonly OPENBAO_ROLE='codewire-source-dev-publisher'
readonly OPENBAO_AUDIENCE='openbao-codewire-source-dev-publisher'
readonly OPENBAO_KEY='openbao://codewire-runtime'
readonly GHCR_HOST='ghcr.io'
readonly HARBOR_HOST="${CODEWIRE_IMAGE_REGISTRY:?set to the image registry host}"
readonly PROVENANCE_SOURCE_URL="$PIPELINE_SOURCE_URL"
readonly PROVENANCE_BUILDER_ID="$PIPELINE_BUILDER_ID"
readonly COSIGN_IMAGE="$HARBOR_HOST/oci-approved/sigstore/cosign/cosign@sha256:6ca1127dc1e9ff19f3f2bfa214936813a86fbbf52919652eda49d393c888ad3c"
readonly SIGNING_CONFIG_SOURCE="$ROOT/scripts/ci/images/cosign-private-signing-config.json"
readonly EXPECTED_OS_SCAN_SUPPLYCHAIN='47a53e3035dbbd040f3249bd2ac858617a7c8fd7'
readonly -a CURL_BOUNDS=(--connect-timeout 10 --max-time 30)

: "${GITHUB_SHA:?GITHUB_SHA is required}"
: "${GITHUB_REF:?GITHUB_REF is required}"
: "${ACTIONS_ID_TOKEN_REQUEST_URL:?Forgejo OIDC request URL is required}"
: "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:?Forgejo OIDC request token is required}"
readonly MAIN_CI_RUN="${CODEWIRE_MAIN_CI_RUN:-}"
if [[ "$sign_target" != os-scan-pass ]]; then
  [[ "$MAIN_CI_RUN" =~ ^[1-9][0-9]*$ ]] || {
    echo "Runtime signing requires main CI's verifying ci.yaml run (CODEWIRE_MAIN_CI_RUN)" >&2
    exit 1
  }
fi

[[ "$GITHUB_REF" == refs/heads/main ]] || {
  echo 'Runtime signing is restricted to canonical main' >&2
  exit 1
}
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ && "$GITHUB_SHA" != 0000000000000000000000000000000000000000 ]] || {
  echo 'Runtime signing requires an exact Git object ID' >&2
  exit 1
}
signing_inputs=("$PUBLIC_KEY_INPUT" "$SIGNING_CONFIG_SOURCE")
if [[ "$sign_target" == os-scan-pass ]]; then
  signing_inputs+=("$os_scan_receipt")
elif [[ "$sign_target" != single && "$sign_target" != release-manifest ]]; then
  signing_inputs+=("$BUNDLE_INPUT")
fi
for input in "${signing_inputs[@]}"; do
  [[ -f "$input" && -r "$input" && ! -L "$input" ]] || {
    echo "Runtime signing input is missing, unreadable, or a symbolic link: $input" >&2
    exit 1
  }
done

umask 077
mkdir -p "${RUNNER_TEMP:-$ROOT/.tmp}"
work="$(mktemp -d "${RUNNER_TEMP:-$ROOT/.tmp}/codewire-runtime-signing.XXXXXX")"
docker_config="$work/docker-config"
bundle="$work/image-bundle.json"
public_key="$work/codewire-runtime-signing.pub"
signing_config="$work/signing-config.json"
# Each family signs in its own background process with its own short-lived
# identity files; token_dir names this process's directory.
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
if [[ "$sign_target" != single && "$sign_target" != os-scan-pass && "$sign_target" != release-manifest ]]; then
  install -m 0400 "$BUNDLE_INPUT" "$bundle"
fi
install -m 0400 "$PUBLIC_KEY_INPUT" "$public_key"
install -m 0400 "$SIGNING_CONFIG_SOURCE" "$signing_config"
openssl pkey -pubin -in "$public_key" -noout >/dev/null 2>&1 || {
  echo 'Runtime signing public key is invalid' >&2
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
os_scan_scanner_rev=''
os_scan_db_built=''
if [[ "$sign_target" == os-scan-pass ]]; then
  [[ "$single_family" =~ ^(dashboard|derp|daemon|services|mesh|egress|kvm-device-plugin|metal-worker|trustee-custody|pod-runtime)$ ]] || {
    echo "Unsupported OS-package scan family for runtime signing: $single_family" >&2
    exit 1
  }
  [[ "$single_ref" =~ ^"$HARBOR_HOST"/codewire/"$single_family"@sha256:[0-9a-f]{64}$ ]] || {
    echo "The $single_family image to attest must be a codewire/$single_family digest reference in Harbor" >&2
    exit 1
  }
  receipt_copy="$work/os-scan-pass.json"
  install -m 0400 "$os_scan_receipt" "$receipt_copy"
  now_args=()
  if [[ -n "${IMAGE_SCAN_NOW:-}" ]]; then
    now_args=(--now "$IMAGE_SCAN_NOW")
  fi
  receipt_meta="$(python3 -I -B "$ROOT/scripts/ci/images/image-os-scan-policy.py" verify-pass-receipt \
    --family "$single_family" \
    --image "$single_ref" \
    --scanner-rev "$EXPECTED_OS_SCAN_SUPPLYCHAIN" \
    --receipt "$receipt_copy" \
    "${now_args[@]}")" || {
    echo "OS-package scan pass receipt failed verification for $single_family ($single_ref)" >&2
    exit 1
  }
  os_scan_scanner_rev="$(sed -nE 's/^scanner_revision=([0-9a-f]{40})$/\1/p' <<<"$receipt_meta")"
  os_scan_db_built="$(sed -nE 's/^db_built=([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)$/\1/p' <<<"$receipt_meta")"
  [[ "$os_scan_scanner_rev" == "$EXPECTED_OS_SCAN_SUPPLYCHAIN" && -n "$os_scan_db_built" ]] || {
    echo "OS-package scan pass receipt metadata is incomplete for $single_family" >&2
    exit 1
  }
elif [[ "$sign_target" == single || "$sign_target" == release-manifest ]]; then
  [[ "$single_ref" =~ ^"$HARBOR_HOST"/codewire/"$single_family"@sha256:[0-9a-f]{64}$ ]] || {
    echo "The $single_family image to sign must be a codewire/$single_family digest reference in Harbor" >&2
    exit 1
  }
else
  python3 "$ROOT/scripts/ci/images/image-bundle.py" validate "$bundle"
  jq -e --arg sha "$GITHUB_SHA" '.source.sha == $sha' "$bundle" >/dev/null || {
    echo 'Runtime image bundle source does not match the workflow source' >&2
    exit 1
  }
fi

# A carried-forward image keeps the provenance of the protected build that
# produced its bits, which is the planner-certified deployed baseline, not the
# workflow head. Callers pass each family's exact built-from source; any value
# other than the head must equal the trusted deploy-selection baseline so the
# relaxation can never reach an arbitrary revision.
deploy_baseline="${CODEWIRE_DEPLOY_BASELINE_SHA:-}"
if [ -n "$deploy_baseline" ]; then
  [[ "$deploy_baseline" =~ ^[0-9a-f]{40}$ \
    && "$deploy_baseline" != 0000000000000000000000000000000000000000 ]] || {
    echo 'Runtime signing baseline source is invalid' >&2
    exit 1
  }
fi

built_from_for() {
  local family="$1"
  local reference="${2:-}"
  local value_var="CODEWIRE_BUILT_FROM_${family^^}" value
  local fp_var="CODEWIRE_IMAGE_FINGERPRINT_${family^^}" fp
  # A family name may hold a hyphen (pod-runtime); a variable name may not.
  value_var="${value_var//-/_}"
  fp_var="${fp_var//-/_}"
  value="${!value_var:-$GITHUB_SHA}"
  fp="${!fp_var:-}"
  [[ "$value" =~ ^[0-9a-f]{40}$ \
    && "$value" != 0000000000000000000000000000000000000000 ]] || {
    echo "Runtime built-from source for $family is invalid" >&2
    return 1
  }
  if [ "$value" != "$GITHUB_SHA" ] && [ "$value" != "$deploy_baseline" ]; then
    if [[ "$fp" =~ ^[0-9a-f]{64}$ ]]; then
      if ! git -C "$ROOT" merge-base --is-ancestor "$value" "$GITHUB_SHA" 2>/dev/null; then
        echo "Runtime built-from source for $family ($value) is not an ancestor of $GITHUB_SHA" >&2
        return 1
      fi
      if [[ "$sign_target" == delivery && -n "$reference" ]]; then
        if ! run_cosign false verify \
            --key "$public_key" \
            --insecure-ignore-tlog \
            --new-bundle-format=true \
            --annotations "dev.codewire.image-family=$family" \
            --annotations "dev.codewire.verified=main-ci" \
            --annotations "dev.codewire.built-from-sha=$value" \
            "$reference" >/dev/null 2>&1 \
          && ! run_cosign false verify \
            --key "$public_key" \
            --insecure-ignore-tlog \
            --new-bundle-format=true \
            --annotations "dev.codewire.image-family=$family" \
            --annotations "dev.codewire.verified=main-ci" \
            --annotations "dev.codewire.source-sha=$value" \
            "$reference" >/dev/null 2>&1; then
          echo "Runtime built-from source for $family ($value) lacks a prior verified main-ci Cosign signature on $reference" >&2
          return 1
        fi
      fi
    else
      echo "Runtime built-from source for $family is neither the workflow source nor the certified deployed baseline" >&2
      return 1
    fi
  fi
  printf '%s\n' "$value"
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

# Log in to one registry with an OpenBao KV credential: PATH HOST SECRET_FIELD.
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
# Delivery, single images, release manifests, and OS-scan pass attestations sign in Harbor; the mirror signs in GHCR.
if [[ "$sign_target" == delivery || "$sign_target" == single || "$sign_target" == release-manifest || "$sign_target" == os-scan-pass ]]; then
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

verify_native_attestations() {
  local family="$1" reference="$2" expected_revision="$3" provenance_output sbom_output
  provenance_output="$work/${family}.$(printf '%s' "$reference" | sha256sum | cut -d' ' -f1).provenance.json"
  sbom_output="$work/${family}.$(printf '%s' "$reference" | sha256sum | cut -d' ' -f1).sbom.json"
  DOCKER_CONFIG="$docker_config" docker buildx imagetools inspect \
    --format '{{json .Provenance.SLSA}}' "$reference" >"$provenance_output"
  jq -e \
    --arg builder "$PROVENANCE_BUILDER_ID" \
    --arg revision "$expected_revision" \
    --arg source "$PROVENANCE_SOURCE_URL" '
      .buildDefinition.buildType
        == "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md"
      and .runDetails.builder.id == $builder
      and .runDetails.metadata.buildkit_metadata.vcs.revision == $revision
      and .runDetails.metadata.buildkit_metadata.vcs.source == $source
      and ([((.buildDefinition.internalParameters // {}) | keys[])
        | select(startswith("github_"))] | length == 0)
    ' "$provenance_output" >/dev/null || {
    echo "Runtime provenance is invalid for $family in $reference" >&2
    return 1
  }
  DOCKER_CONFIG="$docker_config" docker buildx imagetools inspect \
    --format '{{json .SBOM.SPDX}}' "$reference" >"$sbom_output"
  jq -e '
    .spdxVersion == "SPDX-2.3"
    and (.documentNamespace | type == "string" and length > 0)
    and (.packages | type == "array" and length > 0)
  ' "$sbom_output" >/dev/null || {
    echo "Runtime SBOM is invalid for $family in $reference" >&2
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
  local family="$1" reference="$2" built_from="$3"
  run_cosign false verify \
    --key "$public_key" \
    --insecure-ignore-tlog \
    --new-bundle-format=true \
    --annotations "dev.codewire.image-family=$family" \
    --annotations "dev.codewire.source-sha=$GITHUB_SHA" \
    --annotations "dev.codewire.built-from-sha=$built_from" \
    --annotations "dev.codewire.verified=main-ci" \
    --annotations "dev.codewire.ci-run=$MAIN_CI_RUN" \
    "$reference"
}

sign_reference() {
  local family="$1" reference="$2" built_from="$3"
  if verify_signature "$family" "$reference" "$built_from" >/dev/null 2>&1; then
    printf 'Runtime signature already accepted: family=%s ref=%s\n' "$family" "$reference"
    return
  fi
  # The publisher role deliberately issues short-lived tokens. A complete
  # runtime set contains ten registry references, and Cosign trust discovery
  # can consume a material part of that lease. Bind a fresh job OIDC exchange
  # to each required signature instead of sharing one token across the set.
  refresh_openbao_token
  run_cosign true sign --yes \
    --key "$OPENBAO_KEY" \
    --signing-config "$signing_config" \
    --new-bundle-format=true \
    --annotations "dev.codewire.image-family=$family" \
    --annotations "dev.codewire.source-sha=$GITHUB_SHA" \
    --annotations "dev.codewire.built-from-sha=$built_from" \
    --annotations "dev.codewire.verified=main-ci" \
    --annotations "dev.codewire.ci-run=$MAIN_CI_RUN" \
    "$reference" >/dev/null
  verify_signature "$family" "$reference" "$built_from" >/dev/null
  printf 'Runtime signature accepted: family=%s ref=%s\n' "$family" "$reference"
}

sign_family() {
  local family="$1" harbor_ref="$2" digest built_from reference
  token_dir="$work/sign-$family"
  mkdir -m 0700 "$token_dir"
  digest="${harbor_ref##*@}"
  if [[ "$sign_target" == delivery || "$sign_target" == single ]]; then
    reference="$harbor_ref"
  else
    reference="$GHCR_HOST/codewiresh/${family}@${digest}"
  fi
  built_from="$(built_from_for "$family" "$reference")"
  verify_native_attestations "$family" "$reference" "$built_from"
  sign_reference "$family" "$reference" "$built_from"
}

verify_os_scan_signature() {
  local family="$1" reference="$2" scanner_rev="$3" db_built="$4"
  run_cosign false verify \
    --key "$public_key" \
    --insecure-ignore-tlog \
    --new-bundle-format=true \
    --annotations "dev.codewire.image-family=$family" \
    --annotations "dev.codewire.source-sha=$GITHUB_SHA" \
    --annotations "dev.codewire.os-scan=pass" \
    --annotations "dev.codewire.os-scan-scanner=$scanner_rev" \
    --annotations "dev.codewire.os-scan-db-built=$db_built" \
    "$reference"
}

sign_os_scan_pass() {
  local family="$1" reference="$2" scanner_rev="$3" db_built="$4"
  token_dir="$work/sign-os-scan-$family"
  mkdir -m 0700 "$token_dir"
  if verify_os_scan_signature "$family" "$reference" "$scanner_rev" "$db_built" >/dev/null 2>&1; then
    printf 'OS-package scan pass signature already accepted: family=%s ref=%s db_built=%s\n' \
      "$family" "$reference" "$db_built"
    return
  fi
  refresh_openbao_token
  run_cosign true sign --yes \
    --key "$OPENBAO_KEY" \
    --signing-config "$signing_config" \
    --new-bundle-format=true \
    --annotations "dev.codewire.image-family=$family" \
    --annotations "dev.codewire.source-sha=$GITHUB_SHA" \
    --annotations "dev.codewire.os-scan=pass" \
    --annotations "dev.codewire.os-scan-scanner=$scanner_rev" \
    --annotations "dev.codewire.os-scan-db-built=$db_built" \
    "$reference" >/dev/null
  verify_os_scan_signature "$family" "$reference" "$scanner_rev" "$db_built" >/dev/null
  printf 'OS-package scan pass signature accepted: family=%s ref=%s scanner=%s db_built=%s\n' \
    "$family" "$reference" "$scanner_rev" "$db_built"
}

if [[ "$sign_target" == release-manifest ]]; then
  token_dir="$work/sign-release-manifest"
  mkdir -m 0700 "$token_dir"
  if ! run_cosign false verify \
      --key "$public_key" \
      --insecure-ignore-tlog \
      --new-bundle-format=true \
      --annotations "dev.codewire.image-family=release-manifest" \
      --annotations "dev.codewire.source-sha=$GITHUB_SHA" \
      --annotations "dev.codewire.verified=main-ci" \
      --annotations "dev.codewire.main-ci-run=$MAIN_CI_RUN" \
      "$single_ref" >/dev/null 2>&1; then
    refresh_openbao_token
    run_cosign true sign --yes \
      --key "$OPENBAO_KEY" \
      --signing-config "$signing_config" \
      --new-bundle-format=true \
      --annotations "dev.codewire.image-family=release-manifest" \
      --annotations "dev.codewire.source-sha=$GITHUB_SHA" \
      --annotations "dev.codewire.verified=main-ci" \
      --annotations "dev.codewire.main-ci-run=$MAIN_CI_RUN" \
      "$single_ref" >/dev/null
    run_cosign false verify \
      --key "$public_key" \
      --insecure-ignore-tlog \
      --new-bundle-format=true \
      --annotations "dev.codewire.image-family=release-manifest" \
      --annotations "dev.codewire.source-sha=$GITHUB_SHA" \
      --annotations "dev.codewire.verified=main-ci" \
      --annotations "dev.codewire.main-ci-run=$MAIN_CI_RUN" \
      "$single_ref" >/dev/null
  fi
  echo "Verified and signed the exact release-manifest artifact in Harbor, verified by ci.yaml run $MAIN_CI_RUN"
  exit 0
fi

if [[ "$sign_target" == os-scan-pass ]]; then
  sign_os_scan_pass "$single_family" "$single_ref" "$os_scan_scanner_rev" "$os_scan_db_built"
  exit 0
fi

if [[ "$sign_target" == single ]]; then
  sign_family "$single_family" "$single_ref"
  display="$single_family"
  [[ "$single_family" != egress ]] || display=cw-egress
  echo "Verified and signed the exact $display image in Harbor, verified by ci.yaml run $MAIN_CI_RUN"
  exit 0
fi

# The five families are independent: verify and sign them concurrently, each
# with its own identity exchange, then report them in bundle order. Any
# failure fails the whole set; nothing downstream runs on a partial set.
families=()
pids=()
while IFS=$'\t' read -r family harbor_ref; do
  [[ "$family" =~ ^(dashboard|derp|daemon|services|mesh)$ ]] || {
    echo "Runtime image bundle names an unknown family: $family" >&2
    exit 1
  }
  ( sign_family "$family" "$harbor_ref" ) \
    >"$work/sign-$family.out" 2>"$work/sign-$family.err" &
  families+=("$family")
  pids+=("$!")
done < <(jq -r '.images[] | [.family, .ref] | @tsv' "$bundle")
[[ "${#families[@]}" -eq 5 ]] || {
  echo 'Runtime image bundle must name exactly five families' >&2
  exit 1
}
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
  printf 'Runtime signing failed for: %s\n' "${failed[*]}" >&2
  exit 1
fi

if [[ "$sign_target" == delivery ]]; then
  echo "Verified and signed the exact five-image runtime set in Harbor, verified by ci.yaml run $MAIN_CI_RUN"
else
  echo "Verified and signed the exact five-image runtime set in the GHCR mirror, verified by ci.yaml run $MAIN_CI_RUN"
fi
