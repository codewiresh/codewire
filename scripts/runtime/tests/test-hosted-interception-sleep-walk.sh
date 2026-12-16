#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WALK="$ROOT/scripts/runtime/dev/hosted-interception-sleep-walk.sh"
mkdir -p "$ROOT/.tmp"
TEST_TMP="$(mktemp -d "$ROOT/.tmp/codewire-hosted-interception-sleep-walk-tests.XXXXXX")"
chmod 0700 "$TEST_TMP"

readonly PERSONAL_EMAIL="success+codewire-dev-personal-walk@simulator.amazonses.com"

cleanup() { rm -rf -- "$TEST_TMP"; }
trap cleanup EXIT
fail() { printf 'hosted-interception-sleep-walk tests: %s\n' "$*" >&2; exit 1; }

make_fake_cw() {
  cat >"$1" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$MOCK_STATE/argv"
[[ "$1 $2" == '--server https://codewire-dev.sh' ]] || exit 90
shift 2
S="$MOCK_STATE"
event() { printf '%s\n' "$*" >>"$S/events"; }
new_id() { printf '%08x-0000-4000-8000-%012x\n' "$(wc -l <"$S/ids")" "$RANDOM"; printf 'x\n' >>"$S/ids"; }
save() { mv "$S/next.json" "$S/$1.json"; }
profile_ref() {
  local ref="$1"
  if [[ "$ref" == id:* ]]; then jq -r --arg id "${ref#id:}" '.[] | select(.id == $id) | .id' "$S/profiles.json"
  else jq -r --arg name "$ref" '.[] | select(.name == $name) | .id' "$S/profiles.json"; fi
}
walk_line() {
  printf 'WALK %s at=2026-12-16T00:00:00Z http=%s error_type=%s rid=%s refusal=%s ca=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' "$1" "$2" "$3" "$(new_id)" "$4"
}
case "$*" in
  'whoami --output json') jq -n --arg email "$EMAIL" '{email: $email}' ;;
  'credentials --cloud list --output json') cat "$S/credentials.json" ;;
  'credentials --cloud profiles list --output json') cat "$S/profiles.json" ;;
  '--cloud ls --output json') cat "$S/sandboxes.json" ;;
  'credentials --cloud add anthropic --name '*)
    name="$6" key="$(cat)"
    printf '%s\n' "$key" >>"$S/keys"
    id="$(new_id)"
    event "created credential $id"
    jq --arg id "$id" --arg name "$name" '. + [{id: $id, name: $name, provider: "anthropic", status: "active"}]' \
      "$S/credentials.json" >"$S/next.json" && save credentials ;;
  'credentials --cloud --profile '*' set anthropic id:'*)
    ref="$4" credential="${7#id:}"
    id="$(profile_ref "$ref")"
    if [[ -n "$id" ]]; then
      jq --arg id "$id" --arg c "$credential" \
        'map(if .id == $id then .entries.anthropic = $c | .revision += 1 else . end)' "$S/profiles.json" >"$S/next.json"
    else
      id="$(new_id)"
      event "created profile $id"
      jq --arg id "$id" --arg name "$ref" --arg c "$credential" \
        '. + [{id: $id, name: $name, is_default: (length == 0), revision: 1, entries: {anthropic: $c}}]' \
        "$S/profiles.json" >"$S/next.json"
    fi
    save profiles ;;
  'credentials --cloud --profile id:'*' delete --yes')
    id="${4#id:}"
    event "delete-profile $id"
    jq --arg id "$id" 'map(select(.id != $id))' "$S/profiles.json" >"$S/next.json"
    save profiles ;;
  'credentials --cloud delete id:'*' --yes')
    id="${4#id:}"
    event "delete-credential $id"
    jq --arg id "$id" 'map(select(.id != $id))' "$S/credentials.json" >"$S/next.json"
    save credentials ;;
  'credentials --cloud revoke id:'*' --yes')
    id="${4#id:}"
    event "revoke-credential $id"
    jq --arg id "$id" 'map(if .id == $id then .status = "revoked" else . end)' "$S/credentials.json" >"$S/next.json"
    save credentials ;;
  '--cloud create --name '*' --profile id:'*' --file '*' --ttl 30m --yes')
    name="$4" profile="${6#id:}"
    id="$(new_id)"
    event "created sandbox $id"
    jq --arg id "$id" --arg name "$name" --arg p "$profile" '. + [{id: $id, name: $name, profile: $p, state: "running"}]' \
      "$S/sandboxes.json" >"$S/next.json" && save sandboxes ;;
  '--cloud suspend '*)
    event "suspend $3"
    jq --arg id "$3" 'map(if .id == $id then .state = "running" | .suspended_at = "2026-12-16T00:00:00Z" else . end)' "$S/sandboxes.json" >"$S/next.json" && save sandboxes ;;
  '--cloud resume '*)
    event "resume $3"
    jq --arg id "$3" 'map(if .id == $id then .state = "running" | del(.suspended_at) else . end)' "$S/sandboxes.json" >"$S/next.json" && save sandboxes ;;
  '--cloud hibernate '*)
    event "hibernate $3"
    jq --arg id "$3" 'map(if .id == $id then .state = "stopped" | del(.suspended_at) | .hibernated_at = "2026-12-16T00:00:00Z" else . end)' "$S/sandboxes.json" >"$S/next.json" && save sandboxes ;;
  '--cloud start '*)
    event "start $3"
    jq --arg id "$3" 'map(if .id == $id then .state = "running" | del(.hibernated_at) else . end)' "$S/sandboxes.json" >"$S/next.json" && save sandboxes ;;
  '--cloud info '*' --output json')
    jq --arg id "$3" '[.[] | select(.id == $id)]' "$S/sandboxes.json" ;;
  '--cloud rm '*' --yes')
    event "delete-sandbox $3"
    jq --arg id "$3" 'map(select(.id != $id))' "$S/sandboxes.json" >"$S/next.json" && save sandboxes ;;
  'run --cloud --in '*)
    mode="${12}"
    event "session $mode"
    case "$mode" in
      pre-sleep)
        echo 'WALK key at=2026-12-16T00:00:00Z placeholder=1 canary=0 ca=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        walk_line pre-sleep-1 401 authentication_error none ;;
      post-suspend)
        echo 'WALK kept a_kept=1'
        walk_line post-suspend-1 401 authentication_error none ;;
      post-hibernate)
        echo 'WALK kept a_kept=1'
        walk_line post-hibernate-1 401 authentication_error none ;;
      post-revoke)
        echo 'WALK kept a_kept=1'
        walk_line post-revoke-1 403 none credential_revoked ;;
      fleet-probe)
        walk_line fleet-probe-1 401 authentication_error none ;;
      fleet-revoked)
        walk_line fleet-revoked-1 403 none credential_revoked ;;
      *) exit 93 ;;
    esac ;;
  *)
    printf 'unexpected cw args: %s\n' "$*" >&2
    exit 91 ;;
esac
FAKE
  chmod 0700 "$1"
}

STATE="$TEST_TMP/state"
RUNTIME_DIR="$TEST_TMP/run"
mkdir -p "$STATE" "$RUNTIME_DIR/cw"
chmod 0700 "$STATE" "$RUNTIME_DIR" "$RUNTIME_DIR/cw"
FAKE_CW="$TEST_TMP/cw"
make_fake_cw "$FAKE_CW"

printf '[]\n' >"$STATE/credentials.json"
printf '[{"id":"00000000-0000-4000-8000-000000000001","name":"personal-walk-default","is_default":true,"revision":1,"entries":{}}]\n' >"$STATE/profiles.json"
printf '[]\n' >"$STATE/sandboxes.json"
: >"$STATE/ids"
: >"$STATE/events"
: >"$STATE/argv"
: >"$STATE/keys"

out="$TEST_TMP/walk.out"
env -i PATH="$PATH" HOME="$TEST_TMP" XDG_RUNTIME_DIR="$RUNTIME_DIR" \
  CODEWIRE_SERVER_URL="https://codewire-dev.sh" \
  EXPECTED_PERSONAL_WALK_USER_EMAIL="$PERSONAL_EMAIL" \
  CW_CONFIG_DIR="$RUNTIME_DIR/cw" \
  CW_BIN="$FAKE_CW" \
  MOCK_STATE="$STATE" \
  EMAIL="$PERSONAL_EMAIL" \
  "$WALK" --fleet 2 >"$out" 2>&1 || { cat "$out" >&2; fail "walk failed"; }

grep -qF 'PASS ' "$out" || fail "missing PASS line"
grep -qF 'suspend ' "$STATE/events" || fail "missing suspend event"
grep -qF 'hibernate ' "$STATE/events" || fail "missing hibernate event"
grep -qF 'revoke-credential ' "$STATE/events" || fail "missing revoke event"
[[ "$(jq 'length' "$STATE/sandboxes.json")" == 0 ]] || fail "sandboxes leaked"
[[ "$(jq 'length' "$STATE/credentials.json")" == 0 ]] || fail "credentials leaked"
[[ "$(jq 'length' "$STATE/profiles.json")" == 1 ]] || fail "walk profile leaked"

printf 'PASS hosted-interception-sleep-walk tests\n'
