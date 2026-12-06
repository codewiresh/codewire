#!/usr/bin/env bash
# Record and compare Dev acceptance's continuity Sandbox Pod identity across a
# delivery or rehearsal (#6095).
#
# Companion to scripts/runtime/dev/ensure-continuity-sandbox.sh. Reads the
# standing --org-secrets continuity Sandbox's live Pod incarnation (pod_uid,
# generation, bound_at) through cw before and after a delivery and fails when
# the Pod changed. Prints the exact Dev acceptance line contract with no
# account, Sandbox, or Pod identifiers:
#   [dev-acceptance] pod-continuity held
#   [dev-acceptance] pod-continuity replaced cause=generation|rebind|pod
#   [dev-acceptance] pod-continuity not-observed reason=missing|unavailable|no-before
#
# Usage (under scripts/runtime/dev/with-dev-smoke-auth.sh for read/rehearse):
#   check-pod-continuity.sh read NAME OUT
#   check-pod-continuity.sh compare BEFORE AFTER
#   check-pod-continuity.sh rehearse NAME -- COMMAND [ARGS...]
set -euo pipefail

readonly DEV_SERVER_URL=https://codewire-dev.sh
readonly LINE='[dev-acceptance] pod-continuity'
readonly UUID_RE='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
readonly INSTANT_RE='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$'

usage() {
  printf 'usage: check-pod-continuity.sh read NAME OUT | compare BEFORE AFTER | rehearse NAME -- COMMAND [ARGS...]\n' >&2
  exit 2
}

refuse() {
  printf '%s refused reason=%s\n' "$LINE" "$1" >&2
  exit 1
}

write_reading() { # PATH JSON
  local out="$1" json="$2"
  [[ ! -L "$out" ]] || refuse output-path
  umask 077
  printf '%s\n' "$json" >"$out"
}

validate_read_env() { # NAME
  local name="$1" command
  [[ "$name" =~ ^[a-z][a-z0-9-]{0,47}$ ]] || refuse name
  [[ "${CODEWIRE_SERVER_URL:-}" == "$DEV_SERVER_URL" ]] || refuse server
  [[ "${CODEWIRE_DEV_SMOKE_API_KEY:-}" =~ ^cw_[0-9a-f]{64}$ ]] || refuse api-key
  for command in jq timeout mktemp; do
    command -v "$command" >/dev/null 2>&1 || refuse tools
  done
}

# read_pod_state NAME OUT: write one strict-shape JSON reading to OUT without
# printing any identifiers. Operational/shape errors record {"unavailable":true}.
read_pod_state() {
  local name="$1" out="$2" cw work state id
  validate_read_env "$name"
  cw="${CW_BIN:-cw}"

  umask 077
  work="$(mktemp -d "${TMPDIR:-/tmp}/pod-continuity-read.XXXXXX")" || refuse tools
  trap 'rm -rf -- "$work"' RETURN

  export CODEWIRE_API_KEY="$CODEWIRE_DEV_SMOKE_API_KEY"
  unset CODEWIRE_DEV_SMOKE_API_KEY
  export CW_CONFIG_DIR="$work/cw-config" CODEWIRE_NATIVE_STATE_ROOT="$work/native-v1"
  mkdir -m 0700 "$CW_CONFIG_DIR"

  if ! timeout 60 "$cw" --cloud ls --output json </dev/null >"$work/ls.json" 2>"$work/ls.err"; then
    write_reading "$out" '{"unavailable":true}'
    return 0
  fi

  if ! jq -c --arg name "$name" '
      if type != "array" then error("not an array") else . end |
      [.[] | select(.name == $name)] |
      if length > 1 then error("ambiguous") elif length == 1 then .[0] else empty end
    ' "$work/ls.json" >"$work/sandbox.json" 2>/dev/null; then
    write_reading "$out" '{"unavailable":true}'
    return 0
  fi

  if [[ ! -s "$work/sandbox.json" ]]; then
    write_reading "$out" '{"missing":true}'
    return 0
  fi

  id="$(jq -r '.id // empty' "$work/sandbox.json" 2>/dev/null || true)"
  if [[ ! "$id" =~ $UUID_RE ]]; then
    write_reading "$out" '{"unavailable":true}'
    return 0
  fi

  if ! timeout 60 "$cw" --cloud info "$name" --output json </dev/null >"$work/info.json" 2>"$work/info.err"; then
    write_reading "$out" '{"unavailable":true}'
    return 0
  fi

  # A continuity Sandbox must have idle-stop disabled, no TTL, and organization
  # secrets selected so binding_bootstrap_check covers digest and generation.
  if ! jq -e --arg id "$id" '
      .id == $id and .type == "sandbox" and .idle_stop_seconds == 0 and .ttl_seconds == null
      and (.source_selection.secrets.organization == true)
    ' "$work/info.json" >/dev/null 2>&1; then
    write_reading "$out" '{"unavailable":true}'
    return 0
  fi

  state="$(jq -r '.state // empty' "$work/info.json" 2>/dev/null || true)"
  if [[ "$state" == stopped ]]; then
    write_reading "$out" '{"missing":true}'
    return 0
  fi
  if [[ "$state" != running ]]; then
    write_reading "$out" '{"unavailable":true}'
    return 0
  fi

  if ! timeout 60 "$cw" --cloud runtime info "$name" --output json </dev/null >"$work/runtime.json" 2>"$work/runtime.err"; then
    write_reading "$out" '{"unavailable":true}'
    return 0
  fi

  if jq -ce --arg id "$id" --arg uuid "$UUID_RE" --arg instant "$INSTANT_RE" '
      select(
        (.incarnation | type == "object")
        and ((.incarnation.environmentId // .incarnation.environment_id) == $id)
        and ((.incarnation.podUid // .incarnation.pod_uid) as $pod
             | ($pod | type == "string") and ($pod | test($uuid)))
        and ((.incarnation.bindingBoundAt // .incarnation.binding_bound_at) as $bound
             | ($bound | type == "string") and ($bound | test($instant)))
        and ((.incarnation.environmentGeneration // .incarnation.environment_generation // 0) as $raw_gen
             | (if ($raw_gen | type) == "number" then ($raw_gen == ($raw_gen | floor) and $raw_gen >= 0)
                elif ($raw_gen | type) == "string" then ($raw_gen | test("^(0|[1-9][0-9]{0,19})$"))
                else false end))
      )
      | {
          bound_at: (.incarnation.bindingBoundAt // .incarnation.binding_bound_at),
          generation: ((.incarnation.environmentGeneration // .incarnation.environment_generation // 0) | tonumber),
          pod_uid: (.incarnation.podUid // .incarnation.pod_uid)
        }
    ' "$work/runtime.json" >"$work/reading.json" 2>/dev/null; then
    write_reading "$out" "$(cat "$work/reading.json")"
  else
    write_reading "$out" '{"unavailable":true}'
  fi
}

# classify_reading FILE: prints observed, missing, or unavailable.
classify_reading() {
  local file="$1"
  if [[ ! -f "$file" || -L "$file" ]]; then
    printf 'unavailable\n'
    return 0
  fi
  jq -r --arg uuid "$UUID_RE" --arg instant "$INSTANT_RE" '
      if . == {"missing": true} then "missing"
      elif . == {"unavailable": true} then "unavailable"
      elif (type == "object")
        and ((keys | sort) == ["bound_at", "generation", "pod_uid"])
        and (.pod_uid | type == "string" and test($uuid))
        and (.bound_at | type == "string" and test($instant))
        and (.generation | type == "number" and . == floor and . >= 0)
      then "observed"
      else "unavailable"
      end
    ' "$file" 2>/dev/null || printf 'unavailable\n'
}

compare_readings() { # BEFORE AFTER
  local before="$1" after="$2" before_kind after_kind cause
  command -v jq >/dev/null 2>&1 || refuse tools
  after_kind="$(classify_reading "$after")"
  before_kind="$(classify_reading "$before")"
  if [[ "$after_kind" != observed ]]; then
    printf '%s not-observed reason=%s\n' "$LINE" "$after_kind"
    return 0
  fi
  if [[ "$before_kind" != observed ]]; then
    printf '%s not-observed reason=no-before\n' "$LINE"
    return 0
  fi
  cause="$(jq -rn --slurpfile b "$before" --slurpfile a "$after" '
      if $b[0].generation != $a[0].generation then "generation"
      elif $b[0].bound_at != $a[0].bound_at then "rebind"
      elif $b[0].pod_uid != $a[0].pod_uid then "pod"
      else "held"
      end
    ')"
  if [[ "$cause" == held ]]; then
    printf '%s held\n' "$LINE"
    return 0
  fi
  printf '%s replaced cause=%s\n' "$LINE" "$cause"
  return 1
}

rehearse_delivery() { # NAME -- COMMAND [ARGS...]
  local name="$1" work rc=0
  shift
  [[ $# -ge 2 && "$1" == -- ]] || usage
  shift
  validate_read_env "$name"
  umask 077
  work="$(mktemp -d "${TMPDIR:-/tmp}/pod-continuity-rehearse.XXXXXX")" || refuse tools
  trap 'rm -rf -- "$work"' RETURN

  ( read_pod_state "$name" "$work/before.json" )
  "$@" || rc=$?
  if (( rc != 0 )); then
    return "$rc"
  fi
  ( read_pod_state "$name" "$work/after.json" )
  compare_readings "$work/before.json" "$work/after.json"
}

[[ $# -ge 1 ]] || usage
case "$1" in
  read)
    [[ $# -eq 3 ]] || usage
    read_pod_state "$2" "$3"
    ;;
  compare)
    [[ $# -eq 3 ]] || usage
    compare_readings "$2" "$3"
    ;;
  rehearse)
    [[ $# -ge 4 ]] || usage
    shift
    rehearse_delivery "$@"
    ;;
  *) usage ;;
esac
