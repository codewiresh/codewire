#!/usr/bin/env bash
# Fail-closed Harbor fp-<hash> reuse check for auxiliary image build jobs.
#
#   check-fp-reuse.sh FAMILY FINGERPRINT
#
# Logs into Harbor with the pull-only robot, extracts the preloaded pinned
# Cosign binary, and runs verify-fp-reuse.py to prove that
# <registry>/codewire/<family>:fp-<fingerprint> exists, carries a valid
# main-CI Cosign signature under the pinned runtime key, descends linearly
# from GITHUB_SHA, and (for OS-scanned families) carries a valid
# dev.codewire.os-scan=pass signature for the pinned scanner revision.
#
# Prints exactly "present" on stdout when every invariant holds, or "absent"
# on any missing tag, invalid signature, stale OS scan, or lookup error.
set -euo pipefail

usage() {
  echo 'Usage: check-fp-reuse.sh FAMILY FINGERPRINT' >&2
  exit 2
}

[[ $# -eq 2 ]] || usage
readonly FAMILY="$1"
readonly FINGERPRINT="$2"
[[ "$FINGERPRINT" =~ ^[0-9a-f]{64}$ ]] || usage

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly REGISTRY="${CODEWIRE_IMAGE_REGISTRY:?set to the image registry host}"
readonly HEAD_SHA="${GITHUB_SHA:?GITHUB_SHA is required}"
readonly PUBLIC_KEY="${CODEWIRE_RUNTIME_SIGNING_PUB:-$ROOT/scripts/ci/trust/codewire-runtime-signing.pub}"
readonly COSIGN_IMAGE="$REGISTRY/oci-approved/sigstore/cosign/cosign@sha256:6ca1127dc1e9ff19f3f2bfa214936813a86fbbf52919652eda49d393c888ad3c"
readonly FETCHER="${OPENBAO_HARBOR_CREDENTIAL_FETCHER:-$ROOT/scripts/ci/setup/fetch-openbao-harbor-credentials.sh}"
readonly docker_bin="${DOCKER_BIN:-docker}"

umask 077
work="$(mktemp -d "${RUNNER_TEMP:-$ROOT/.tmp}/codewire-fp-reuse-check.XXXXXX")"
cosign_container=''
cleanup() {
  if [[ -n "$cosign_container" ]]; then
    "$docker_bin" rm -f "$cosign_container" >/dev/null 2>&1 || true
  fi
  find "$work" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf -- "$work"
}
trap cleanup EXIT

fail_closed() {
  printf '[check-fp-reuse] %s fp-%s -> absent (%s)\n' "$FAMILY" "$FINGERPRINT" "$*" >&2
  printf 'absent\n'
  exit 0
}

docker_config="$work/docker-config"
mkdir -m 0700 "$docker_config"

if [[ ! -x "$FETCHER" ]]; then
  fail_closed "Harbor pull credential fetcher is missing or not executable"
fi
if ! "$FETCHER" --pull "$work/username" "$work/password" >&2; then
  fail_closed "unable to fetch Harbor pull credentials"
fi
if ! DOCKER_CONFIG="$docker_config" "$docker_bin" login "$REGISTRY" \
    --username "$(<"$work/username")" --password-stdin <"$work/password" >/dev/null 2>&1; then
  fail_closed "unable to log into Harbor"
fi
shred -u "$work/password" 2>/dev/null || rm -f "$work/password"

cosign_bin="${CODEWIRE_COSIGN_BIN:-}"
if [[ -z "$cosign_bin" ]]; then
  if ! "$docker_bin" image inspect --format '{{.Id}}' "$COSIGN_IMAGE" >/dev/null 2>&1; then
    fail_closed "preloaded Cosign image is unavailable"
  fi
  if ! cosign_container="$("$docker_bin" create --pull=never "$COSIGN_IMAGE" version 2>/dev/null)" \
      || [[ ! "$cosign_container" =~ ^[a-f0-9]{12,64}$ ]]; then
    fail_closed "unable to create Cosign extraction container"
  fi
  cosign_bin="$work/cosign"
  if ! "$docker_bin" cp "$cosign_container:/ko-app/cosign" "$cosign_bin" >/dev/null 2>&1; then
    fail_closed "unable to extract Cosign binary"
  fi
  "$docker_bin" rm -f "$cosign_container" >/dev/null 2>&1 || true
  cosign_container=''
  chmod 0500 "$cosign_bin"
fi

result_json="$work/result.json"
result_err="$work/result.err"
if ! DOCKER_CONFIG="$docker_config" \
    CODEWIRE_COSIGN_BIN="$cosign_bin" \
    DOCKER_BIN="$docker_bin" \
    python3 -I -B "$ROOT/scripts/ci/images/verify-fp-reuse.py" check \
      --family "$FAMILY" \
      --fingerprint "$FINGERPRINT" \
      --head-sha "$HEAD_SHA" \
      --public-key "$PUBLIC_KEY" \
      --registry "$REGISTRY" \
      --repo "$ROOT" \
      --strict >"$result_json" 2>"$result_err"; then
  reason="$(jq -r '.reason // empty' "$result_json" 2>/dev/null || true)"
  detail="$(jq -r '.detail // empty' "$result_json" 2>/dev/null || true)"
  if [[ -z "$reason" ]]; then
    reason="verify_failed"
    detail="$(head -n 5 "$result_err" | tr '\n' ' ')"
  fi
  fail_closed "${reason}: ${detail}"
fi

reusable="$(jq -r '.reusable // false' "$result_json" 2>/dev/null || echo false)"
digest="$(jq -r '.digest // empty' "$result_json" 2>/dev/null || true)"
ref="$(jq -r '.ref // empty' "$result_json" 2>/dev/null || true)"
built_from="$(jq -r '.builtFromSha // empty' "$result_json" 2>/dev/null || true)"
if [[ "$reusable" == "true" && "$digest" =~ ^sha256:[0-9a-f]{64}$ && "$ref" == *@"$digest" ]]; then
  if [[ -n "${CODEWIRE_FP_REUSE_REF_FILE:-}" ]]; then
    printf '%s\n' "$ref" >"$CODEWIRE_FP_REUSE_REF_FILE"
  fi
  printf '[check-fp-reuse] %s fp-%s -> present (%s, builtFromSha=%s)\n' \
    "$FAMILY" "$FINGERPRINT" "$digest" "$built_from" >&2
  printf 'present\n'
  exit 0
fi

fail_closed "unexpected verify-fp-reuse response"
