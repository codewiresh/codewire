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
family='' source='' verified=''
args=("$@")
for ((index = 0; index < ${#args[@]}; index += 1)); do
  case "${args[$index]}" in
    --annotations)
      value="${args[$((index + 1))]}"
      case "$value" in
        dev.codewire.image-family=*) family="${value#*=}" ;;
        dev.codewire.source-sha=*) source="${value#*=}" ;;
        dev.codewire.verified=*) verified="${value#*=}" ;;
      esac
      ;;
  esac
done
json=false
[[ " $* " != *' --output json '* ]] || json=true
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

printf '[test-verify-support-image-signatures] Support image signature verification contract passed\n'
