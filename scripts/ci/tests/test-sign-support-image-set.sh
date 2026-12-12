#!/usr/bin/env bash
set -euo pipefail
unset CODEWIRE_OPENBAO_ADDR

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
export CODEWIRE_IMAGE_REGISTRY=registry.example.invalid
export GITHUB_SERVER_URL=https://forgejo-internal.tail.example.invalid/
export CODEWIRE_SOURCE_URL=https://git.example.invalid/codewire/codewire.git
readonly SIGNER="$ROOT/scripts/ci/images/sign-support-image-set.sh"
readonly COSIGN_IMAGE='registry.example.invalid/oci-approved/sigstore/cosign/cosign@sha256:6ca1127dc1e9ff19f3f2bfa214936813a86fbbf52919652eda49d393c888ad3c'

fail() {
  printf '[test-sign-support-image-set] ERROR: %s\n' "$*" >&2
  exit 1
}

bash -n "$SIGNER"
[[ -x "$SIGNER" ]] || fail 'signer is not executable'

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/sign-support-image-set.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/tmp"
docker_log="$work/docker.log"
cosign_log="$work/cosign.log"
curl_log="$work/curl.log"
login_roles="$work/login-roles.log"
signature_state="$work/signatures"
signature_annotations="$work/signature-annotations"
: >"$docker_log"
: >"$cosign_log"
: >"$curl_log"
: >"$login_roles"
: >"$signature_state"
: >"$signature_annotations"

cat >"$work/bin/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
output=''
data_binary=''
args=("$@")
for ((index = 0; index < ${#args[@]}; index += 1)); do
  case "${args[$index]}" in
    --output) output="${args[$((index + 1))]}" ;;
    --data-binary) data_binary="${args[$((index + 1))]}" ;;
  esac
done
[[ -n "$output" ]]
url="${args[$((${#args[@]} - 1))]}"
printf '%s\n' "$url" >>"${CURL_LOG:?}"
case "$url" in
  *'/id_token?'*'audience=openbao-codewire-source-support-signer')
    printf '%s\n' '{"value":"synthetic-support-jwt"}' >"$output"
    ;;
  */v1/auth/forgejo-jwt/login)
    [[ "$data_binary" == @* ]]
    role="$(jq -er '.role' "${data_binary#@}")"
    printf '%s\n' "$role" >>"${LOGIN_ROLES:?}"
    [[ "$role" == codewire-source-support-signer ]]
    printf '%s\n' '{"auth":{"client_token":"synthetic-support-openbao-token"}}' >"$output"
    ;;
  */v1/platform/data/ci/codewire/ghcr-publisher)
    printf '%s\n' '{"data":{"data":{"username":"ghcr-user","token":"synthetic-ghcr-token"}}}' >"$output"
    ;;
  */v1/platform/data/ci/codewire/harbor-publisher)
    printf '%s\n' '{"data":{"data":{"username":"robot$codewire+publisher","password":"synthetic-harbor-password"}}}' >"$output"
    ;;
  *) printf 'unexpected curl URL: %s\n' "$url" >&2; exit 1 ;;
esac
SH
chmod 0755 "$work/bin/curl"

cat >"$work/fake-cosign" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$(printf '%q ' "$@")" >>"${COSIGN_LOG:?}"
command="${1:-}"
reference="${!#:-}"
case "$command" in
  version)
    printf '%s\n' 'cosign synthetic'
    ;;
  sign)
    [[ "${BAO_ADDR:-}" == https://openbao.example.invalid ]]
    [[ "${BAO_TOKEN:-}" == synthetic-support-openbao-token ]]
    [[ -f "${DOCKER_CONFIG:?}/config.json" ]]
    [[ " $* " == *' --key openbao://codewire-support '* ]]
    [[ " $* " != *'codewire-runtime'* ]]
    signing_config=''
    args=("$@")
    for ((index = 0; index < ${#args[@]}; index += 1)); do
      if [[ "${args[$index]}" == --signing-config ]]; then
        signing_config="${args[$((index + 1))]}"
      fi
    done
    [[ -f "$signing_config" && ! -L "$signing_config" ]]
    jq -e '
      .mediaType == "application/vnd.dev.sigstore.signingconfig.v0.2+json"
      and .rekorTlogConfig == {}
      and .tsaConfig == {}
    ' "$signing_config" >/dev/null
    [[ " $* " == *' --new-bundle-format=true '* ]]
    if [[ -n "${FAKE_SIGN_BARRIER:-}" ]]; then
      printf '%s\n' "$reference" | sha256sum | cut -d' ' -f1 >"$FAKE_SIGN_BARRIER/$BASHPID"
      for _ in $(seq 1 100); do
        [[ "$(find "$FAKE_SIGN_BARRIER" -type f | wc -l)" -lt 2 ]] || break
        sleep 0.1
      done
      [[ "$(find "$FAKE_SIGN_BARRIER" -type f | wc -l)" -ge 2 ]]
    fi
    if [[ "${FAKE_DROP_SIGNATURE:-0}" != 1 ]]; then
      grep -Fxq "$reference" "$SIGNATURE_STATE" || printf '%s\n' "$reference" >>"$SIGNATURE_STATE"
      for ((index = 0; index < ${#args[@]}; index += 1)); do
        if [[ "${args[$index]}" == --annotations ]]; then
          printf '%s %s\n' "$reference" "${args[$((index + 1))]}" >>"$SIGNATURE_ANNOTATIONS"
        fi
      done
    fi
    ;;
  verify)
    [[ -z "${BAO_ADDR:-}" && -z "${BAO_TOKEN:-}" ]]
    [[ -f "${DOCKER_CONFIG:?}/config.json" ]]
    public_key=''
    args=("$@")
    for ((index = 0; index < ${#args[@]}; index += 1)); do
      if [[ "${args[$index]}" == --key ]]; then
        public_key="${args[$((index + 1))]}"
      fi
    done
    [[ -f "$public_key" && ! -L "$public_key" ]]
    [[ " $* " == *' --insecure-ignore-tlog '* ]]
    [[ " $* " == *' --new-bundle-format=true '* ]]
    grep -Fxq "$reference" "$SIGNATURE_STATE"
    for ((index = 0; index < ${#args[@]}; index += 1)); do
      if [[ "${args[$index]}" == --annotations ]]; then
        grep -Fxq "$reference ${args[$((index + 1))]}" "$SIGNATURE_ANNOTATIONS"
      fi
    done
    ;;
  *) exit 64 ;;
esac
SH
chmod 0755 "$work/fake-cosign"

cat >"$work/bin/docker" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$(printf '%q ' "$@")" >>"${DOCKER_LOG:?}"
case "${1:-} ${2:-}" in
  'login registry.example.invalid')
    [[ "$(cat)" == synthetic-harbor-password ]]
    mkdir -p "${DOCKER_CONFIG:?}"
    printf '{"auths":{"registry.example.invalid":{}}}\n' >"$DOCKER_CONFIG/config.json"
    ;;
  'login ghcr.io')
    [[ "$(cat)" == synthetic-ghcr-token ]]
    mkdir -p "${DOCKER_CONFIG:?}"
    printf '{"auths":{"ghcr.io":{}}}\n' >"$DOCKER_CONFIG/config.json"
    ;;
  'image inspect')
    [[ "${FAKE_COSIGN_MISSING:-0}" != 1 ]] || exit 1
    printf 'sha256:%064d\n' 0
    ;;
  create\ *)
    [[ " $* " == *' --pull=never '* && " $* " == *" ${COSIGN_IMAGE_EXPECTED:?} "* && "${!#}" == version ]]
    printf '%s\n' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    ;;
  cp\ *)
    cp "${FAKE_COSIGN:?}" "$3"
    ;;
  rm\ *)
    ;;
  'buildx imagetools')
    [[ "${3:-}" == inspect && "${4:-}" == --format ]]
    fmt="${5:-}"
    rev="${FAKE_PROV_REVISION:-${SOURCE_SHA_EXPECTED:?}}"
    builder="${FAKE_PROV_BUILDER:-https://codewire.sh/ci/builders/protected-delivery/v1}"
    source_url="${FAKE_PROV_SOURCE:-https://git.example.invalid/codewire/codewire.git}"
    extra_internal="${FAKE_PROV_INTERNAL_PARAMS:-}"
    [[ -n "$extra_internal" ]] || extra_internal='{}'
    if [[ "$fmt" == '{{json .Provenance}}' ]]; then
      if [[ "${FAKE_MISSING_ARM64_PROV:-0}" == 1 ]]; then
        jq -n --arg rev "$rev" --arg builder "$builder" --arg source "$source_url" --argjson ip "$extra_internal" '{
          "linux/amd64": {
            "SLSA": {
              "buildDefinition": {
                "buildType": "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md",
                "internalParameters": $ip
              },
              "runDetails": {
                "builder": {"id": $builder},
                "metadata": {"buildkit_metadata": {"vcs": {"revision": $rev, "source": $source}}}
              }
            }
          }
        }'
      else
        jq -n --arg rev "$rev" --arg builder "$builder" --arg source "$source_url" --argjson ip "$extra_internal" '{
          "linux/amd64": {
            "SLSA": {
              "buildDefinition": {
                "buildType": "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md",
                "internalParameters": $ip
              },
              "runDetails": {
                "builder": {"id": $builder},
                "metadata": {"buildkit_metadata": {"vcs": {"revision": $rev, "source": $source}}}
              }
            }
          },
          "linux/arm64": {
            "SLSA": {
              "buildDefinition": {
                "buildType": "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md",
                "internalParameters": $ip
              },
              "runDetails": {
                "builder": {"id": $builder},
                "metadata": {"buildkit_metadata": {"vcs": {"revision": $rev, "source": $source}}}
              }
            }
          }
        }'
      fi
    elif [[ "$fmt" == '{{json .SBOM}}' ]]; then
      if [[ "${FAKE_BAD_SBOM:-0}" == 1 ]]; then
        printf '{"linux/amd64":{"SPDX":{"spdxVersion":"SPDX-2.2","documentNamespace":"x","packages":[]}}}\n'
      else
        printf '{"linux/amd64":{"SPDX":{"spdxVersion":"SPDX-2.3","documentNamespace":"urn:amd64","packages":[{"name":"base"}]}},"linux/arm64":{"SPDX":{"spdxVersion":"SPDX-2.3","documentNamespace":"urn:arm64","packages":[{"name":"base"}]}}}\n'
      fi
    else
      printf 'unexpected imagetools format: %s\n' "$fmt" >&2
      exit 1
    fi
    ;;
  *)
    printf 'unexpected docker args: %s\n' "$*" >&2
    exit 1
    ;;
esac
SH
chmod 0755 "$work/bin/docker"

# Synthetic throwaway P-256 public key for openssl validation.
openssl ecparam -name prime256v1 -genkey -noout -out "$work/priv.pem" 2>/dev/null
openssl pkey -in "$work/priv.pem" -pubout -out "$work/support.pub" 2>/dev/null
rm -f "$work/priv.pem"
public_key="$work/support.pub"

source_sha='1111111111111111111111111111111111111111'
base_digest="sha256:$(printf 'a%.0s' {1..64})"
ws_digest="sha256:$(printf 'b%.0s' {1..64})"
base_ref="registry.example.invalid/codewire/base@${base_digest}"
ws_ref="registry.example.invalid/codewire/workspace@${ws_digest}"

run_signer() {
  PATH="$work/bin:$PATH" \
    RUNNER_TEMP="$work/tmp" \
    GITHUB_REF="${TEST_GITHUB_REF:-refs/heads/main}" \
    ACTIONS_ID_TOKEN_REQUEST_URL='https://forgejo.example.invalid/id_token?run=1' \
    ACTIONS_ID_TOKEN_REQUEST_TOKEN='synthetic-oidc-request-token' \
    DOCKER_LOG="$docker_log" \
    COSIGN_LOG="$cosign_log" \
    CURL_LOG="$curl_log" \
    LOGIN_ROLES="$login_roles" \
    SIGNATURE_STATE="$signature_state" \
    SIGNATURE_ANNOTATIONS="$signature_annotations" \
    FAKE_COSIGN="$work/fake-cosign" \
    COSIGN_IMAGE_EXPECTED="$COSIGN_IMAGE" \
    SOURCE_SHA_EXPECTED="$source_sha" \
    "$SIGNER" "$@"
}

# 1. Harbor signing signs base and workspace concurrently with Option B identity.
barrier="$work/barrier"
mkdir -p "$barrier"
FAKE_SIGN_BARRIER="$barrier" run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key" \
  >"$work/harbor.out" 2>"$work/harbor.err" ||
  fail "Harbor support signing failed: $(cat "$work/harbor.err")"
grep -Fq "Verified and signed the exact support image pair in Harbor for source $source_sha" "$work/harbor.out" ||
  fail "missing Harbor completion line: $(cat "$work/harbor.out")"
grep -Fxq "$base_ref" "$signature_state" || fail 'base Harbor ref not signed'
grep -Fxq "$ws_ref" "$signature_state" || fail 'workspace Harbor ref not signed'
grep -Fxq "$base_ref dev.codewire.image-family=base" "$signature_annotations" || fail 'missing base family annotation'
grep -Fxq "$ws_ref dev.codewire.image-family=workspace" "$signature_annotations" || fail 'missing workspace family annotation'
grep -Fxq "$ws_ref dev.codewire.source-sha=$source_sha" "$signature_annotations" || fail 'missing source-sha annotation'
grep -Fxq "$ws_ref dev.codewire.verified=main-ci" "$signature_annotations" || fail 'missing verified=main-ci annotation'
! grep -Fq 'codewire-runtime' "$cosign_log" || fail 'support signer touched runtime key'
! grep -Fq 'codewire-source-dev-publisher' "$login_roles" || fail 'support signer used dev publisher role'
[[ "$(grep -c '^codewire-source-support-signer$' "$login_roles")" -ge 3 ]] ||
  fail "expected fresh support-signer OIDC exchanges, got: $(cat "$login_roles")"

# 2. Idempotent rerun skips signing already-verified digests.
: >"$cosign_log"
run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key" >"$work/idempotent.out" 2>"$work/idempotent.err" ||
  fail "idempotent rerun failed: $(cat "$work/idempotent.err")"
grep -Fq 'Support signature already accepted: family=base' "$work/idempotent.out" || fail 'base not skipped on idempotent rerun'
grep -Fq 'Support signature already accepted: family=workspace' "$work/idempotent.out" || fail 'workspace not skipped on idempotent rerun'
! grep -Fq 'sign ' "$cosign_log" || fail "idempotent rerun invoked cosign sign: $(cat "$cosign_log")"

# 3. GHCR mirror signing signs ghcr.io/codewiresh/(base|workspace)@digest with GHCR login.
: >"$cosign_log"
run_signer --ghcr-mirror "$base_ref" "$ws_ref" "$source_sha" "$public_key" \
  >"$work/ghcr.out" 2>"$work/ghcr.err" ||
  fail "GHCR mirror signing failed: $(cat "$work/ghcr.err")"
grep -Fq "Verified and signed the exact support image pair in the GHCR mirror for source $source_sha" "$work/ghcr.out" ||
  fail "missing GHCR completion line: $(cat "$work/ghcr.out")"
grep -Fxq "ghcr.io/codewiresh/base@${base_digest}" "$signature_state" || fail 'base GHCR ref not signed'
grep -Fxq "ghcr.io/codewiresh/workspace@${ws_digest}" "$signature_state" || fail 'workspace GHCR ref not signed'

# 4. Negative cases must fail closed.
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

: >"$signature_state"
: >"$signature_annotations"

TEST_GITHUB_REF=refs/heads/feature refuse non-main 'restricted to canonical main' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"
refuse bad-sha 'exact Git object ID' \
  run_signer "$base_ref" "$ws_ref" '0000000000000000000000000000000000000000' "$public_key"
refuse wrong-base-ref 'codewire/base digest reference' \
  run_signer "$ws_ref" "$ws_ref" "$source_sha" "$public_key"
refuse wrong-ws-ref 'codewire/workspace digest reference' \
  run_signer "$base_ref" "$base_ref" "$source_sha" "$public_key"

ln -s "$public_key" "$work/key-link.pub"
refuse symlink-key 'symbolic link' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$work/key-link.pub"

printf 'not a pem key\n' >"$work/bad.pub"
refuse bad-key 'public key is invalid' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$work/bad.pub"

FAKE_COSIGN_MISSING=1 refuse missing-cosign 'not preloaded' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"
FAKE_MISSING_ARM64_PROV=1 refuse missing-arm64-prov 'provenance is invalid' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"
FAKE_PROV_REVISION='2222222222222222222222222222222222222222' refuse wrong-revision 'provenance is invalid' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"
FAKE_PROV_BUILDER='https://evil.example.invalid/builder' refuse wrong-builder 'provenance is invalid' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"
FAKE_PROV_INTERNAL_PARAMS='{"github_token":"nope"}' refuse github-internal-param 'provenance is invalid' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"
FAKE_BAD_SBOM=1 refuse bad-sbom 'SBOM is invalid' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"
FAKE_DROP_SIGNATURE=1 refuse post-sign-verify-fail 'Support signing failed for' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"

# 5. --os-scan-pass attaches dev.codewire.os-scan=pass from a verified pass receipt
#    (accepting a receipt scanned from either Harbor or its exact-digest GHCR mirror).
: >"$signature_state"
: >"$signature_annotations"
: >"$cosign_log"
readonly os_scan_scanner='47a53e3035dbbd040f3249bd2ac858617a7c8fd7'
readonly os_scan_db_built='2026-12-06T06:00:00Z'
readonly os_scan_now='2026-12-06T12:00:00Z'

cat >"$work/ws-pass-ghcr.json" <<JSON
{
  "schema_version": 1,
  "status": "pass",
  "family": "workspace",
  "image": "ghcr.io/codewiresh/workspace@${ws_digest}",
  "scanner_revision": "${os_scan_scanner}",
  "db_built": "${os_scan_db_built}"
}
JSON

IMAGE_SCAN_NOW="$os_scan_now" run_signer --os-scan-pass workspace "$ws_ref" \
  "$work/ws-pass-ghcr.json" "$source_sha" "$public_key" \
  >"$work/os-scan-harbor.out" 2>"$work/os-scan-harbor.err" ||
  fail "Harbor --os-scan-pass failed: $(cat "$work/os-scan-harbor.err")"
grep -Fq "Support OS-package scan pass signature accepted: family=workspace ref=$ws_ref" "$work/os-scan-harbor.out" ||
  fail "missing Harbor OS-scan pass line: $(cat "$work/os-scan-harbor.out")"
grep -Fxq "$ws_ref dev.codewire.os-scan=pass" "$signature_annotations" || fail 'missing os-scan=pass annotation'
grep -Fxq "$ws_ref dev.codewire.os-scan-scanner=${os_scan_scanner}" "$signature_annotations" || fail 'missing scanner annotation'
grep -Fxq "$ws_ref dev.codewire.os-scan-db-built=${os_scan_db_built}" "$signature_annotations" || fail 'missing db-built annotation'
! grep -Fq 'codewire-runtime' "$cosign_log" || fail 'support os-scan signer touched runtime key'

# Idempotent --os-scan-pass skips signing.
: >"$cosign_log"
IMAGE_SCAN_NOW="$os_scan_now" run_signer --os-scan-pass workspace "$ws_ref" \
  "$work/ws-pass-ghcr.json" "$source_sha" "$public_key" \
  >"$work/os-scan-idem.out" 2>"$work/os-scan-idem.err" ||
  fail "idempotent --os-scan-pass failed: $(cat "$work/os-scan-idem.err")"
grep -Fq 'Support OS-package scan pass signature already accepted: family=workspace' "$work/os-scan-idem.out" ||
  fail "idempotent --os-scan-pass did not skip: $(cat "$work/os-scan-idem.out")"
! grep -Fq 'sign ' "$cosign_log" || fail "idempotent --os-scan-pass invoked cosign sign: $(cat "$cosign_log")"

# --os-scan-pass --ghcr-mirror signs the GHCR mirror digest.
: >"$cosign_log"
IMAGE_SCAN_NOW="$os_scan_now" run_signer --os-scan-pass --ghcr-mirror workspace "$ws_ref" \
  "$work/ws-pass-ghcr.json" "$source_sha" "$public_key" \
  >"$work/os-scan-ghcr.out" 2>"$work/os-scan-ghcr.err" ||
  fail "GHCR --os-scan-pass failed: $(cat "$work/os-scan-ghcr.err")"
grep -Fxq "ghcr.io/codewiresh/workspace@${ws_digest} dev.codewire.os-scan=pass" "$signature_annotations" ||
  fail 'missing GHCR os-scan=pass annotation'

# Negative --os-scan-pass cases fail closed.
IMAGE_SCAN_NOW="$os_scan_now" refuse os-scan-bad-family 'Unsupported OS-package scan family' \
  run_signer --os-scan-pass dashboard \
  "registry.example.invalid/codewire/dashboard@${ws_digest}" "$work/ws-pass-ghcr.json" "$source_sha" "$public_key"

cat >"$work/ws-pass-wrong-digest.json" <<JSON
{
  "schema_version": 1,
  "status": "pass",
  "family": "workspace",
  "image": "ghcr.io/codewiresh/workspace@${base_digest}",
  "scanner_revision": "${os_scan_scanner}",
  "db_built": "${os_scan_db_built}"
}
JSON
IMAGE_SCAN_NOW="$os_scan_now" refuse os-scan-wrong-digest 'pass receipt image does not match' \
  run_signer --os-scan-pass workspace "$ws_ref" \
  "$work/ws-pass-wrong-digest.json" "$source_sha" "$public_key"

IMAGE_SCAN_NOW='2026-12-20T12:00:00Z' refuse os-scan-stale-db 'pass receipt failed verification' \
  run_signer --os-scan-pass workspace "$ws_ref" \
  "$work/ws-pass-ghcr.json" "$source_sha" "$public_key"

# 6. Aliased support-pair signing (#6405): verifies the Git alias proof and
#    native provenance against CODEWIRE_PROVENANCE_REVISION while signing the
#    selected SOURCE_SHA annotation.
: >"$signature_state"
: >"$signature_annotations"
: >"$cosign_log"
alias_origin_sha='3333333333333333333333333333333333333333'
alias_calls="$work/alias-verifier.log"
: >"$alias_calls"
cat >"$work/alias-verifier" <<'VERIFIER'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"${ALIAS_VERIFIER_LOG:?}"
[[ "${FAKE_ALIAS_REFUSE:-0}" == 0 ]] || {
  echo 'support alias: the support inputs differ' >&2
  exit 1
}
VERIFIER
chmod 0755 "$work/alias-verifier"

ALIAS_VERIFIER_LOG="$alias_calls" \
  SUPPORT_SIGNING_ALIAS_VERIFIER="$work/alias-verifier" \
  SUPPORT_SIGNING_REPOSITORY="$work" \
  CODEWIRE_PROVENANCE_REVISION="$alias_origin_sha" \
  FAKE_PROV_REVISION="$alias_origin_sha" \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key" \
  >"$work/alias-sign.out" 2>"$work/alias-sign.err" ||
  fail "aliased Harbor support signing failed: $(cat "$work/alias-sign.err")"
grep -Fxq -- "--repository $work --source $source_sha --origin $alias_origin_sha --base-digest $base_digest --workspace-digest $ws_digest" "$alias_calls" ||
  fail "aliased signing did not verify exact alias inputs: $(cat "$alias_calls")"
if ! grep -Fxq "$base_ref dev.codewire.source-sha=$source_sha" "$signature_annotations" ||
    ! grep -Fxq "$ws_ref dev.codewire.source-sha=$source_sha" "$signature_annotations"; then
  fail "aliased signing did not sign under SOURCE_SHA: $(cat "$signature_annotations")"
fi

: >"$cosign_log"
ALIAS_VERIFIER_LOG="$alias_calls" \
  SUPPORT_SIGNING_ALIAS_VERIFIER="$work/alias-verifier" \
  SUPPORT_SIGNING_REPOSITORY="$work" \
  CODEWIRE_PROVENANCE_REVISION="$alias_origin_sha" \
  FAKE_PROV_REVISION="$alias_origin_sha" \
  FAKE_ALIAS_REFUSE=1 \
  refuse alias-refused 'support alias proof failed' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"
! grep -Fq 'sign ' "$cosign_log" || fail 'refused alias still invoked cosign sign'

ALIAS_VERIFIER_LOG="$alias_calls" \
  SUPPORT_SIGNING_ALIAS_VERIFIER="$work/alias-verifier" \
  SUPPORT_SIGNING_REPOSITORY="$work" \
  CODEWIRE_PROVENANCE_REVISION="$alias_origin_sha" \
  FAKE_PROV_REVISION='4444444444444444444444444444444444444444' \
  refuse alias-prov-mismatch 'provenance is invalid' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"

CODEWIRE_PROVENANCE_REVISION='short' refuse alias-bad-rev 'must be a full lowercase commit ID' \
  run_signer "$base_ref" "$ws_ref" "$source_sha" "$public_key"

IMAGE_SCAN_NOW="$os_scan_now" CODEWIRE_PROVENANCE_REVISION="$alias_origin_sha" \
  refuse alias-os-scan 'does not accept CODEWIRE_PROVENANCE_REVISION' \
  run_signer --os-scan-pass workspace "$ws_ref" "$work/ws-pass-ghcr.json" "$source_sha" "$public_key"

printf '[test-sign-support-image-set] Support image signing contract passed\n'
