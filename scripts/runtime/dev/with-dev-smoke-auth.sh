#!/usr/bin/env bash
# Load a dedicated Dev identity (the smoke identity unless --openbao-path names
# another, such as the billing-rehearsal one) from its canonical OpenBao
# document, scrub the owner credential surface, and exec exactly one child.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

readonly OPENBAO_ADDR="${CODEWIRE_OPENBAO_ADDR:-https://openbao.example.invalid}"
readonly SMOKE_OPENBAO_PATH="apps/codewire/dev/ci-smoke"
OPENBAO_PATH="$SMOKE_OPENBAO_PATH"

AUTH_TMPDIR=""

usage() {
  cat <<'USAGE'
Usage:
  scripts/runtime/dev/with-dev-smoke-auth.sh [--openbao-path PATH] [--] [command args...]

Loads the two dedicated Dev identity values (apiKey, userEmail) from a canonical
OpenBao document, by default apps/codewire/dev/ci-smoke, the smoke identity.
--openbao-path names another Dev identity document, apps/codewire/dev/<slug>,
such as apps/codewire/dev/ci-billing-rehearsal (#3381). The values reach the
command as CODEWIRE_DEV_SMOKE_API_KEY and EXPECTED_CODEWIRE_SMOKE_USER_EMAIL.
The wrapper removes all OpenBao and inherited smoke credentials, and execs the
requested command with CODEWIRE_NATIVE_STATE_ROOT naming a local VM state root
that does not exist, so it never reaches the owner's local VMs or starts their
supervisor, and with CW_CONFIG_DIR naming a cw config folder that does not
exist, so a cw the command runs never uses the owner's saved login. The
caller's cw profile settings (CODEWIRE_ORG, CW_*_DIR, mesh and daemon tokens)
are removed. With no command, runs:

  scripts/runtime/dev/smoke-dev-commodity.sh

The wrapper is intentionally non-interactive. It takes a short-lived OpenBao
token from the workstation access client (CODEWIRE_ACCESS_CLIENT, an absolute
path; else an `access` on PATH; else $CODEWIRE_INFRA_DIR/scripts/access), uses
it for the one read, and revokes it before the command
runs. It never uses an inherited token or a saved bao session, and it never
opens a browser.
USAGE
}

log() { printf '[runtime-smoke-auth] %s\n' "$*" >&2; }
die() { printf '[runtime-smoke-auth] ERROR: %s\n' "$*" >&2; exit 1; }

secure_remove() {
  [[ "$#" -gt 0 ]] || return 0
  if command -v shred >/dev/null 2>&1; then
    shred -u -- "$@" 2>/dev/null && return 0
  fi
  rm -f -- "$@" 2>/dev/null
}

cleanup() {
  local status=0
  if [[ -n "$AUTH_TMPDIR" && -d "$AUTH_TMPDIR" ]]; then
    openbao_access_cleanup "$AUTH_TMPDIR" "$OPENBAO_ADDR" || status=1
    while IFS= read -r -d '' file; do secure_remove "$file" || status=1; done \
      < <(find "$AUTH_TMPDIR" -type f -print0)
    find "$AUTH_TMPDIR" -depth -type d -empty -delete 2>/dev/null || status=1
    [[ ! -e "$AUTH_TMPDIR" ]] || status=1
  fi
  AUTH_TMPDIR=""
  return "$status"
}

unset_openbao_environment() {
  local name
  local -a names=( "${!BAO_@}" )
  for name in "${names[@]}"; do
    unset "$name" 2>/dev/null || die 'cannot remove inherited OpenBao environment'
  done
}

trap 'cleanup || true' EXIT
trap 'exit 130' HUP INT TERM

case "$-" in *x*) die 'shell tracing is enabled; rerun without set -x' ;; esac
if [[ "${1:-}" == '-h' || "${1:-}" == '--help' ]]; then usage; exit 0; fi
if [[ "${1:-}" == '--openbao-path' ]]; then
  [[ $# -ge 2 ]] || die '--openbao-path requires a value'
  OPENBAO_PATH="$2"
  shift 2
fi
[[ "$OPENBAO_PATH" =~ ^apps/codewire/dev/[a-z0-9]+(-[a-z0-9]+)*$ ]] ||
  die 'OpenBao path must be apps/codewire/dev/<lowercase-slug>'
readonly OPENBAO_PATH
for command in bao cmp find grep jq mktemp rm sed stat wc; do
  command -v "$command" >/dev/null 2>&1 || die "missing required command: $command"
done
# shellcheck source=scripts/runtime/dev/openbao-access-token.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/dev/openbao-access-token.sh"
openbao_access_admit || die 'the workstation access client is not available'
[[ "${BAO_ADDR:-$OPENBAO_ADDR}" == "$OPENBAO_ADDR" ]] ||
  die 'BAO_ADDR must be the canonical OpenBao Tailnet endpoint'

unset CODEWIRE_DEV_SMOKE_API_KEY EXPECTED_CODEWIRE_SMOKE_USER_EMAIL CODEWIRE_API_KEY \
  2>/dev/null || die 'cannot remove inherited smoke auth environment'
ulimit -c 0 || die 'cannot disable core dumps'

umask 077
AUTH_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/codewire-dev-smoke-auth.XXXXXX")"
chmod 0700 "$AUTH_TMPDIR"
DOCUMENT="$AUTH_TMPDIR/openbao.json"
ERROR_FILE="$AUTH_TMPDIR/openbao.stderr"
API_KEY_FILE="$AUTH_TMPDIR/api-key"
EMAIL_FILE="$AUTH_TMPDIR/user-email"
for file in "$DOCUMENT" "$ERROR_FILE" "$API_KEY_FILE" "$EMAIL_FILE"; do
  : >"$file"
  chmod 0600 "$file"
done

openbao_access_acquire "$AUTH_TMPDIR" codewire-dev-test-identities-reader || die 'no OpenBao token from the access client'
if ! openbao_access_kv_get "$AUTH_TMPDIR" "$OPENBAO_ADDR" "$OPENBAO_PATH" "$DOCUMENT" "$ERROR_FILE"; then
  if grep -Eqi 'permission denied|status code: 403|code 403' "$ERROR_FILE"; then
    die "the access client token lacks the exact Dev path $OPENBAO_PATH"
  fi
  die 'failed to fetch the canonical Dev smoke document; output suppressed'
fi

openbao_access_revoke "$AUTH_TMPDIR" "$OPENBAO_ADDR" ||
  die 'the OpenBao token was not confirmed revoked; the command does not run'

jq -e --arg path "$OPENBAO_PATH" '
  (.data.metadata.version | type == "number" and . > 0) and
  (.data.data | type == "object" and
    (keys == ["apiKey", "userEmail"] or
      ($path == "apps/codewire/dev/ci-billing-rehearsal" and
        keys == ["apiKey", "password", "userEmail"] and
        (.password | type == "string" and test("^[A-Za-z0-9_-]{43}$"))))) and
  (.data.data.apiKey | type == "string" and test("^cw_[0-9a-f]{64}$")) and
  (.data.data.userEmail | type == "string" and
    test("^[^[:space:]@]+@[^[:space:]@]+\\.[^[:space:]@]+$"))
' "$DOCUMENT" >/dev/null || die 'canonical Dev smoke document has an unexpected shape'
jq -er '.data.data.apiKey' "$DOCUMENT" >"$API_KEY_FILE"
jq -er '.data.data.userEmail' "$DOCUMENT" >"$EMAIL_FILE"

IFS= read -r CODEWIRE_DEV_SMOKE_API_KEY <"$API_KEY_FILE"
IFS= read -r EXPECTED_CODEWIRE_SMOKE_USER_EMAIL <"$EMAIL_FILE"
# The child's cw must never reach the owner's local VM state: a lookup there
# can start the owner's supervisor (#3793, #4156). This root lies in the
# private folder cleanup removes, so it does not exist and nothing creates it.
CODEWIRE_NATIVE_STATE_ROOT="$AUTH_TMPDIR/no-local-vm-state"
# Nor may it reach the owner's saved cw login: a `cw org invite` run under this
# wrapper once acted as the owner (codewire#4553). cw reads its login from
# CW_CONFIG_DIR, else ~/.config/cw; this one is private and absent like the
# state root, so a cw the child runs is signed in only with what it is handed.
# HOME itself stays, for the toolchain and kubeconfig the scripts use.
CW_CONFIG_DIR="$AUTH_TMPDIR/no-cw-config"
cleanup || die 'failed to remove temporary smoke auth material'
trap - EXIT HUP INT TERM
unset_openbao_environment
# The caller's cw profile and local data settings stay with the caller.
unset CODEWIRE_API_KEY CODEWIRE_ORG CW_HOST_DATA_DIR CW_LOCAL_MESH_STATE_DIR CW_MESH_DATA_DIR \
  CODEWIRE_DAEMON_AUTH_TOKEN CODEWIRE_MESH_AUTH_TOKEN CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN
export CODEWIRE_DEV_SMOKE_API_KEY EXPECTED_CODEWIRE_SMOKE_USER_EMAIL CODEWIRE_NATIVE_STATE_ROOT CW_CONFIG_DIR

if [[ "${1:-}" == '--' ]]; then shift; fi
if [[ "$#" -eq 0 ]]; then set -- "$ROOT/scripts/runtime/dev/smoke-dev-commodity.sh"; fi

log "loaded the two Dev identity values from canonical OpenBao $OPENBAO_PATH"
exec "$@"
