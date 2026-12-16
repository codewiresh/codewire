#!/usr/bin/env bash
# The suspend, hibernate, and revoke-while-suspended interception walk (#6367)
# behind the hosted front door on Dev, as #6074's synthetic personal-walk
# identity. Run it under with-dev-personal-walk.sh, which signs cw in.
#
# Dev only, synthetic only. A real provider key on this account is an
# incident: revoke it at the provider and delete it here by id. Output is
# shapes, counts, HTTP statuses, refusal codes, request ids, CA digests, and
# object ids, never a key, a placeholder or any other header.
set -euo pipefail

readonly DEV_ORIGIN="https://codewire-dev.sh"
readonly PERSONAL_WALK_EMAIL="success+codewire-dev-personal-walk@simulator.amazonses.com"
readonly E2E_EMAIL="e2e@codewire.sh"
readonly WALK="sleep-walk"
readonly ANCHOR_PROFILE="personal-walk-default"
readonly NAME_PATTERN='^sleep-walk-([0-9]{8})t([0-9]{6})z-[0-9a-f]{6}(-a|-s[0-9]+)?$'
readonly UUID_PATTERN='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
readonly STATE_WINDOW_S=180
readonly REVOKE_WINDOW_S=70

MODE=walk
FLEET_COUNT=0
CRED_ID="" PROFILE_ID="" SANDBOX_ID="" PROJECT="" WALK_STARTED=false
FLEET_IDS=()
FAILED=()

usage() {
  cat <<'USAGE'
Usage:
  CW_BIN=/path/to/cw scripts/runtime/dev/with-dev-personal-walk.sh -- \
    scripts/runtime/dev/hosted-interception-sleep-walk.sh [--fleet N] [--sweep]

Dev only, synthetic only, on standard runtime with hosted interception on. As
the synthetic personal-walk identity:

  1. adds one synthetic Anthropic API key, selects it in a new personal
     profile, and creates a standard Sandbox with that profile;
  2. pre-sleep: verifies placeholder-only ANTHROPIC_AUTH_TOKEN (no canary),
     records the trust CA SHA-256, and sends a proxied request to
     https://api.anthropic.com/v1/messages (expects provider 401);
  3. suspend/resume: runs `cw --cloud suspend`, confirms `suspended`, runs
     `cw --cloud resume`, confirms `running`, and sends the first proxied
     request immediately after resume with the pre-sleep placeholder (expects
     provider 401 on the first attempt without dropping, #6267, same CA);
  4. hibernate/restore: runs `cw --cloud hibernate`, confirms `hibernated`,
     runs `cw --cloud start`, confirms `running`, and sends the first proxied
     request immediately after restore with the pre-hibernate placeholder
     (expects provider 401 on the first attempt, #6267, same CA, #7009);
  5. revoke while suspended: suspends the Sandbox, revokes the credential while
     suspended, resumes the Sandbox, and sends a proxied request with the
     placeholder (expects 403 credential_revoked with nothing sent upstream);
  6. optional (--fleet N): creates N Sandboxes on a fresh active credential
     in the same profile, sends concurrent proxied requests from all N
     Sandboxes (expects provider 401 from each), revokes the credential, and
     confirms all N Sandboxes refuse with 403 credential_revoked;
  7. deletes every Sandbox, profile, and credential it created by exact id,
     even when a step failed, and checks that the account listing matches the
     first listing.

With --sweep, lists stale sleep-walk-* objects older than a day without
deleting anything.
USAGE
}

log() { printf '[hosted-interception-sleep-walk] %s\n' "$*" >&2; }
die() { printf '[hosted-interception-sleep-walk] FAIL: %s\n' "$*" >&2; exit 1; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
fail_step() { FAILED+=("$1"); log "FAIL $1"; }

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --sweep) MODE=sweep; shift ;;
    --fleet)
      [[ "$#" -ge 2 ]] || die '--fleet requires a count'
      [[ "$2" =~ ^[0-9]+$ ]] || die "--fleet count must be a non-negative integer: $2"
      FLEET_COUNT="$2"
      shift 2 ;;
    *) die "unknown option: $1" ;;
  esac
done

case "$-" in *x*) die 'shell tracing is enabled; rerun without set -x' ;; esac
readonly SERVER="${CODEWIRE_SERVER_URL:-}"
[[ "$SERVER" == "$DEV_ORIGIN" ]] ||
  die "this walk is Dev only (server: ${SERVER:-unset})"
[[ "${XDG_RUNTIME_DIR:-}" == /* && -d "$XDG_RUNTIME_DIR" ]] || die 'XDG_RUNTIME_DIR is unset'
case "${HOSTED_WALK_IDENTITY:-personal-walk}" in
  personal-walk)
    WALK_EMAIL="$PERSONAL_WALK_EMAIL"
    [[ "${EXPECTED_PERSONAL_WALK_USER_EMAIL:-}" == "$WALK_EMAIL" && -n "${CW_CONFIG_DIR:-}" ]] ||
      die 'run under with-dev-personal-walk.sh, which signs cw in as the personal-walk identity' ;;
  e2e)
    WALK_EMAIL="$E2E_EMAIL"
    [[ "${CW_CONFIG_DIR:-}" == "$XDG_RUNTIME_DIR"/* ]] ||
      die 'as e2e, cw must be signed in from an isolated config folder under XDG_RUNTIME_DIR' ;;
  *) die "unknown HOSTED_WALK_IDENTITY: $HOSTED_WALK_IDENTITY (personal-walk or e2e)" ;;
esac
readonly WALK_EMAIL
[[ -x "${CW_BIN:-}" ]] || die 'CW_BIN is not an executable cw'
for command in date jq mktemp od sed sleep tr; do
  command -v "$command" >/dev/null 2>&1 || die "missing required command: $command"
done

cw() { "$CW_BIN" --server "$SERVER" "$@"; }
json() { sed -n '/^[[{]/,$p'; }
first() { jq -c 'if type == "array" then .[0] // empty else . end'; }

whoami="$(cw whoami --output json | json | jq -r '.email // empty')" || true
[[ "$whoami" == "$WALK_EMAIL" ]] || die "cw is not signed in as $WALK_EMAIL"

sweep() {
  local now_s stamp kind id name stale=0
  now_s="$(date -u +%s)"
  while IFS=$'\t' read -r kind id name; do
    [[ -n "$kind" && "$name" =~ $NAME_PATTERN ]] || continue
    stamp="$(date -u -d "${BASH_REMATCH[1]} ${BASH_REMATCH[2]:0:2}:${BASH_REMATCH[2]:2:2}:${BASH_REMATCH[2]:4:2}" +%s)" ||
      continue
    (( now_s - stamp > 86400 )) || continue
    stale=$((stale + 1))
    printf 'SWEEP %s id=%s name=%s stale\n' "$kind" "$id" "$name"
  done < <(
    cw credentials --cloud list --output json | json | jq -r '.[] | ["credential", .id, .name] | @tsv'
    cw credentials --cloud profiles list --output json | json | jq -r '.[] | ["profile", .id, .name] | @tsv'
    cw --cloud ls --output json | json | jq -r '.[] | ["sandbox", (.id // .environment_id), .name] | @tsv'
  )
  log "SWEEP stale=$stale deleted=0 (report only; delete each by its id)"
}

if [[ "$MODE" == sweep ]]; then
  sweep
  exit 0
fi

RUN_ID="$(date -u +%Y%m%dt%H%M%Sz)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
readonly NAME="$WALK-$RUN_ID"
[[ "$NAME" =~ $NAME_PATTERN ]] || die 'the run id has an unexpected shape'
START="$(now)"
readonly START
readonly CANARY_A="sk-ant-api03-CWCANARY-SLEEP-WALK-$RUN_ID-a"
readonly CANARY_FLEET="sk-ant-api03-CWCANARY-SLEEP-WALK-$RUN_ID-f"
FLEET_CRED_ID=""

inventory() {
  {
    cw credentials --cloud list --output json | json |
      jq -r '.[] | ["credential", .id, .name, .provider, (.status // "-")] | @tsv'
    cw credentials --cloud profiles list --output json | json |
      jq -r '.[] | ["profile", .id, .name, (if .is_default == true then "default" else "-" end), (.revision // "-" | tostring)] | @tsv'
    cw --cloud ls --output json | json |
      jq -r '.[] | ["sandbox", (.id // .environment_id), .name, "-", "-"] | @tsv'
  } | LC_ALL=C sort
}

credential_id_by_name() {
  cw credentials --cloud list --output json | json | jq -er --arg name "$1" '
    [.[] | select(.name == $name and .provider == "anthropic")]
    | if length == 1 then .[0].id elif length == 0 then "" else error("ambiguous") end'
}
profile_id() {
  cw credentials --cloud profiles list --output json | json | jq -er --arg name "$NAME" '
    [.[] | select(.name == $name)]
    | if length == 1 then .[0].id elif length == 0 then "" else error("ambiguous") end'
}
sandbox_id_by_name() {
  cw --cloud ls --output json | json | jq -er --arg name "$1" '
    [.[] | select(.name == $name)]
    | if length == 1 then (.[0].id // .[0].environment_id) elif length == 0 then ""
      else error("ambiguous") end'
}
sandbox_listed() {
  cw --cloud ls --output json 2>/dev/null | json |
    jq -e --arg id "$1" 'any(.[]; (.id // .environment_id) == $id)' >/dev/null
}
sandbox_state() {
  cw --cloud info "$1" --output json 2>/dev/null | json | first |
    jq -r '
      if (.hibernated_at != null and .hibernated_at != "") or ((.hibernated_at_unix_ms // 0) > 0) then "hibernated"
      elif (.suspended_at != null and .suspended_at != "") or ((.suspended_at_unix_ms // 0) > 0) then "suspended"
      else (.state // .status // "unknown")
      end'
}
wait_for_state() {
  local id="$1" want="$2" state=unknown
  for _ in $(seq 1 $((STATE_WINDOW_S / 3))); do
    state="$(sandbox_state "$id")"
    [[ "$state" == "$want" ]] && return 0
    sleep 3
  done
  log "sandbox $id state is $state (wanted $want after ${STATE_WINDOW_S}s)"
  return 1
}

cleanup() {
  local status=0 attempt id
  if [[ "$WALK_STARTED" != true ]]; then
    [[ -z "$PROJECT" ]] || rm -rf -- "$PROJECT"
    return 0
  fi
  local all_sandboxes=()
  [[ -n "$SANDBOX_ID" ]] || SANDBOX_ID="$(sandbox_id_by_name "$NAME")" || true
  [[ -z "$SANDBOX_ID" ]] || all_sandboxes+=("$SANDBOX_ID")
  for id in "${FLEET_IDS[@]}"; do
    [[ -z "$id" ]] || all_sandboxes+=("$id")
  done
  for id in "${all_sandboxes[@]}"; do
    cw --cloud rm "$id" --yes || { log "removing Sandbox $id failed"; status=1; }
  done
  for id in "${all_sandboxes[@]}"; do
    for attempt in $(seq 1 36); do
      sandbox_listed "$id" || break
      [[ "$attempt" != 36 ]] || { log "Sandbox $id is still listed after 3 minutes"; status=1; }
      sleep 5
    done
  done
  [[ -n "$PROFILE_ID" ]] || PROFILE_ID="$(profile_id)" || true
  if [[ -n "$PROFILE_ID" ]]; then
    for attempt in $(seq 1 24); do
      cw credentials --cloud --profile "id:$PROFILE_ID" delete --yes && break
      [[ "$attempt" != 24 ]] || { log "deleting profile $PROFILE_ID failed for 2 minutes"; status=1; }
      sleep 5
    done
  fi
  [[ -n "$CRED_ID" ]] || CRED_ID="$(credential_id_by_name "$NAME-a")" || true
  [[ -n "$FLEET_CRED_ID" ]] || FLEET_CRED_ID="$(credential_id_by_name "$NAME-f")" || true
  for id in "$CRED_ID" "$FLEET_CRED_ID"; do
    [[ -n "$id" ]] || continue
    cw credentials --cloud delete "id:$id" --yes || { log "deleting credential $id failed"; status=1; }
  done
  local after
  if [[ -n "$PROJECT" && -f "$PROJECT/first-listing" ]] && after="$(inventory)"; then
    local missing
    missing="$(LC_ALL=C comm -23 "$PROJECT/first-listing" <(printf '%s\n' "$after") | wc -l)"
    [[ "$missing" == 0 ]] || { log 'an entry of the first listing changed or is gone'; status=1; }
    if grep -qF "$NAME" <<<"$after"; then
      log "an object named $NAME is still listed"
      status=1
    fi
  else
    log 'no re-list against the first listing'; status=1
  fi
  [[ -z "$PROJECT" ]] || rm -rf -- "$PROJECT"
  log "cleanup at $(now) sandbox=${SANDBOX_ID:-none} fleet=${#FLEET_IDS[@]} profile=${PROFILE_ID:-none} cred=${CRED_ID:-none} $([[ "$status" == 0 ]] && printf 'deleted_and_none_listed' || printf 'INCOMPLETE')"
  return "$status"
}

finish() {
  local status="$1"
  trap - EXIT HUP INT TERM
  cleanup || status=$((status ? status : 1))
  if [[ "${#FAILED[@]}" -gt 0 ]]; then
    log "steps not as expected: ${FAILED[*]}"
    status=$((status ? status : 1))
  fi
  [[ "$status" == 0 ]] && log "PASS run=$RUN_ID pre-sleep suspend-resume hibernate-restore revoke-while-suspended fleet=$FLEET_COUNT"
  exit "$status"
}
trap 'finish $?' EXIT
trap 'exit 130' HUP INT TERM

# shellcheck disable=SC2016
readonly INNER='
set -u; umask 077
d=/codewire/run/egress-trust; h=api.anthropic.com
k=/workspace/.sleep-walk; mkdir -p "$k" && chmod 700 "$k"; a="$k/a"
body="{\"model\":\"claude-haiku-4-5\",\"max_tokens\":8,\"messages\":[{\"role\":\"user\",\"content\":\"Reply with the single word WALKOK\"}]}"
ca_digest() {
  sha256sum "$d/ca.pem" 2>/dev/null | awk "{print \$1}" || echo none
}
probe() { # FILE LABEL
  o=$(mktemp); hd=$(mktemp); at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  c=$(curl -s -o "$o" -D "$hd" --max-time 30 -w "%{http_code}" --cacert "$d/ca.pem" \
    -H "Authorization: Bearer $(cat "$1")" -H "anthropic-version: 2023-06-01" \
    -H "content-type: application/json" --data "$body" https://$h/v1/messages 2>/dev/null)
  t=$(jq -r ".error.type // \"none\"" "$o" 2>/dev/null || echo unparsed)
  r=$(tr -d "\r" < "$hd" | awk -F": " "tolower(\$1)==\"codewire-request-id\" {print \$2}" | tail -1)
  f=$(tr -d "\r" < "$hd" | awk -F": " "tolower(\$1)==\"codewire-refusal\" {print \$2}" | tail -1)
  rm -f "$o" "$hd"
  echo "WALK $2 at=$at http=${c:-000} error_type=$t rid=${r:-none} refusal=${f:-none} ca=$(ca_digest)"
  last=${c:-000}
}
until_refused() { # FILE LABEL SECONDS
  t0=$(date +%s); n=0
  while :; do
    n=$((n + 1)); probe "$1" "$2-$n"
    [ "$last" = 403 ] && break
    [ $(( $(date +%s) - t0 )) -ge "$3" ] && break
    sleep 5
  done
}
case "$1" in
  pre-sleep)
    printf %s "${ANTHROPIC_AUTH_TOKEN-}" > "$a"
    echo "WALK key at=$(date -u +%Y-%m-%dT%H:%M:%SZ) placeholder=$(grep -cE "^(sk-ant-oat01-)?cwp1_[A-Za-z0-9_-]{43}$" "$a") canary=$(printf %s "${ANTHROPIC_AUTH_TOKEN-}${ANTHROPIC_API_KEY-}${CLAUDE_CODE_OAUTH_TOKEN-}" | grep -c CWCANARY) ca=$(ca_digest)"
    probe "$a" pre-sleep-1 ;;
  post-suspend)
    echo "WALK kept a_kept=$([ -s "$a" ] && echo 1 || echo 0)"
    [ -s "$a" ] && probe "$a" post-suspend-1 ;;
  post-hibernate)
    echo "WALK kept a_kept=$([ -s "$a" ] && echo 1 || echo 0)"
    [ -s "$a" ] && probe "$a" post-hibernate-1 ;;
  post-revoke)
    echo "WALK kept a_kept=$([ -s "$a" ] && echo 1 || echo 0)"
    [ -s "$a" ] && until_refused "$a" post-revoke "$2" ;;
  fleet-probe)
    printf %s "${ANTHROPIC_AUTH_TOKEN-}" > "$a"
    probe "$a" fleet-probe-1 ;;
  fleet-revoked)
    [ -s "$a" ] && until_refused "$a" fleet-revoked "$2" ;;
esac
'

inner() {
  local target_id="$1"
  shift
  local raw rc=0 session
  session="sleep-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  raw="$(cw run --cloud --in "$target_id" --name "$session" -- \
    sh -c "$INNER" sh "$@" </dev/null 2>&1)" || rc=$?
  grep -E '^WALK ' <<<"$raw" || true
  if ! grep -qE '^WALK ' <<<"$raw"; then
    log "session $session ($1 on $target_id) printed no WALK line at $(now); cw run exited $rc"
    grep -E '^(✗|error|Error|trace )' <<<"$raw" | cut -c1-200 | sed 's/^/[cw] /' >&2 || true
  fi
}

field() { { grep -oE "(^| )$2=[^ ]*" <<<"$1" || true; } | head -1 | cut -d= -f2; }

log "run $RUN_ID as $WALK_EMAIL on $SERVER at $START; canary marker CWCANARY-SLEEP-WALK-$RUN_ID"
PROJECT="$(mktemp -d "$XDG_RUNTIME_DIR/sleep-walk.XXXXXX")"
inventory >"$PROJECT/first-listing" || die 'cannot list the account before the walk'
profiles="$(cw credentials --cloud profiles list --output json | json)" || die 'cannot list profiles'
MAKE_ANCHOR=false
if ! jq -e 'any(.[]; .is_default == true)' <<<"$profiles" >/dev/null; then
  if [[ "$(jq 'length' <<<"$profiles")" != 0 ]]; then
    die 'the account has profiles but no default'
  elif [[ "$WALK_EMAIL" != "$PERSONAL_WALK_EMAIL" ]]; then
    die "the account has no profile; give $WALK_EMAIL a default profile first"
  fi
  MAKE_ANCHOR=true
fi
WALK_STARTED=true

# --- 1. set up ------------------------------------------------------------------
printf '%s' "$CANARY_A" | cw credentials --cloud add anthropic --name "$NAME-a"
CRED_ID="$(credential_id_by_name "$NAME-a")" || true
[[ "$CRED_ID" =~ $UUID_PATTERN ]] || die 'credential A is not listed by its name'

if [[ "$MAKE_ANCHOR" == true ]]; then
  cw credentials --cloud --profile "$ANCHOR_PROFILE" set anthropic "id:$CRED_ID"
  cw credentials --cloud --profile "$ANCHOR_PROFILE" unset anthropic
fi

cw credentials --cloud --profile "$NAME" set anthropic "id:$CRED_ID"
PROFILE_ID="$(profile_id)" || true
[[ "$PROFILE_ID" =~ $UUID_PATTERN ]] || die 'the new profile is not listed by its name'

jq -n '{version:1, working_directory:"/workspace", agents:{tools:["claude-code"]}}' >"$PROJECT/codewire.json"
cw --cloud create --name "$NAME" --profile "id:$PROFILE_ID" --file "$PROJECT/codewire.json" --ttl 30m --yes
SANDBOX_ID="$(sandbox_id_by_name "$NAME")" || true
[[ "$SANDBOX_ID" =~ $UUID_PATTERN ]] || die 'the Sandbox is not listed by its name'
log "created sandbox=$SANDBOX_ID profile=$PROFILE_ID cred=$CRED_ID"

# --- 2. pre-sleep ---------------------------------------------------------------
log "STEP pre-sleep at $(now)"
out="$(inner "$SANDBOX_ID" pre-sleep)"
printf '%s\n' "$out"
[[ "$(field "$out" placeholder)" == 1 && "$(field "$out" canary)" == 0 ]] ||
  die 'pre-sleep ANTHROPIC_AUTH_TOKEN is not a placeholder or holds a canary'
PRE_CA="$(field "$out" ca)"
line="$(grep -E '^WALK pre-sleep-1 ' <<<"$out" | tail -1 || true)"
if [[ "$(field "$line" http)" == 401 && "$(field "$line" refusal)" == none && "$(field "$line" rid)" =~ $UUID_PATTERN ]]; then
  log "ok   pre-sleep: http=401 rid=$(field "$line" rid) ca=$PRE_CA"
else
  fail_step "pre-sleep (http=$(field "$line" http) refusal=$(field "$line" refusal))"
fi

# --- 3. suspend -> resume -------------------------------------------------------
log "STEP suspend-resume at $(now)"
cw --cloud suspend "$SANDBOX_ID"
wait_for_state "$SANDBOX_ID" suspended || fail_step 'suspend-state'
cw --cloud resume "$SANDBOX_ID"
wait_for_state "$SANDBOX_ID" running || fail_step 'resume-state'

out="$(inner "$SANDBOX_ID" post-suspend)"
printf '%s\n' "$out"
line="$(grep -E '^WALK post-suspend-1 ' <<<"$out" | tail -1 || true)"
POST_SUSP_CA="$(field "$line" ca)"
if [[ "$(field "$out" a_kept)" == 1 && "$(field "$line" http)" == 401 && "$(field "$line" refusal)" == none &&
    "$(field "$line" rid)" =~ $UUID_PATTERN && "$POST_SUSP_CA" == "$PRE_CA" ]]; then
  log "ok   suspend-resume: first request http=401 (no drop) rid=$(field "$line" rid) ca unchanged"
else
  fail_step "suspend-resume (http=$(field "$line" http) refusal=$(field "$line" refusal) ca_match=$([[ "$POST_SUSP_CA" == "$PRE_CA" ]] && echo 1 || echo 0))"
fi

# --- 4. hibernate -> restore ----------------------------------------------------
log "STEP hibernate-restore at $(now)"
cw --cloud hibernate "$SANDBOX_ID"
wait_for_state "$SANDBOX_ID" hibernated || fail_step 'hibernate-state'
cw --cloud start "$SANDBOX_ID"
wait_for_state "$SANDBOX_ID" running || fail_step 'restore-state'

out="$(inner "$SANDBOX_ID" post-hibernate)"
printf '%s\n' "$out"
line="$(grep -E '^WALK post-hibernate-1 ' <<<"$out" | tail -1 || true)"
POST_HIB_CA="$(field "$line" ca)"
if [[ "$(field "$out" a_kept)" == 1 && "$(field "$line" http)" == 401 && "$(field "$line" refusal)" == none &&
    "$(field "$line" rid)" =~ $UUID_PATTERN && "$POST_HIB_CA" == "$PRE_CA" ]]; then
  log "ok   hibernate-restore: first request http=401 (no drop) rid=$(field "$line" rid) ca unchanged (#7009)"
else
  fail_step "hibernate-restore (http=$(field "$line" http) refusal=$(field "$line" refusal) ca_match=$([[ "$POST_HIB_CA" == "$PRE_CA" ]] && echo 1 || echo 0))"
fi

# --- 5. revoke while suspended --------------------------------------------------
log "STEP revoke-while-suspended at $(now)"
cw --cloud suspend "$SANDBOX_ID"
wait_for_state "$SANDBOX_ID" suspended || fail_step 'revoke-suspend-state'
cw credentials --cloud revoke "id:$CRED_ID" --yes
log "revoked credential $CRED_ID while Sandbox $SANDBOX_ID was suspended"
cw --cloud resume "$SANDBOX_ID"
wait_for_state "$SANDBOX_ID" running || fail_step 'revoke-resume-state'

out="$(inner "$SANDBOX_ID" post-revoke "$REVOKE_WINDOW_S")"
printf '%s\n' "$out"
line="$(grep -E '^WALK post-revoke-' <<<"$out" | tail -1 || true)"
if [[ "$(field "$line" http)" == 403 && "$(field "$line" refusal)" == credential_revoked ]]; then
  log "ok   revoke-while-suspended: refused 403 credential_revoked at $(field "$line" at)"
else
  fail_step "revoke-while-suspended (http=$(field "$line" http) refusal=$(field "$line" refusal))"
fi

# --- 6. optional multi-Sandbox fleet on one profile -----------------------------
if [[ "$FLEET_COUNT" -gt 0 ]]; then
  log "STEP fleet ($FLEET_COUNT Sandboxes on one profile) at $(now)"
  printf '%s' "$CANARY_FLEET" | cw credentials --cloud add anthropic --name "$NAME-f"
  FLEET_CRED_ID="$(credential_id_by_name "$NAME-f")" || true
  [[ "$FLEET_CRED_ID" =~ $UUID_PATTERN ]] || die 'fleet credential is not listed'
  cw credentials --cloud --profile "id:$PROFILE_ID" set anthropic "id:$FLEET_CRED_ID"

  for i in $(seq 1 "$FLEET_COUNT"); do
    sname="$NAME-s$i"
    cw --cloud create --name "$sname" --profile "id:$PROFILE_ID" --file "$PROJECT/codewire.json" --ttl 30m --yes
    sid="$(sandbox_id_by_name "$sname")" || true
    [[ "$sid" =~ $UUID_PATTERN ]] || die "fleet Sandbox $sname is not listed"
    FLEET_IDS+=("$sid")
  done
  log "created ${#FLEET_IDS[@]} fleet Sandboxes on profile $PROFILE_ID"

  pids=()
  for i in "${!FLEET_IDS[@]}"; do
    inner "${FLEET_IDS[$i]}" fleet-probe >"$PROJECT/fleet-probe-$i.out" &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || true; done

  fleet_ok=0
  for i in "${!FLEET_IDS[@]}"; do
    out="$(cat "$PROJECT/fleet-probe-$i.out")"
    printf 'FLEET[%d] %s\n' "$((i + 1))" "$out"
    line="$(grep -E '^WALK fleet-probe-1 ' <<<"$out" | tail -1 || true)"
    if [[ "$(field "$line" http)" == 401 && "$(field "$line" refusal)" == none && "$(field "$line" rid)" =~ $UUID_PATTERN ]]; then
      fleet_ok=$((fleet_ok + 1))
    else
      fail_step "fleet-probe-$((i + 1)) (http=$(field "$line" http) refusal=$(field "$line" refusal))"
    fi
  done
  log "ok   fleet-probe: $fleet_ok/$FLEET_COUNT returned provider 401"

  cw credentials --cloud revoke "id:$FLEET_CRED_ID" --yes
  pids=()
  for i in "${!FLEET_IDS[@]}"; do
    inner "${FLEET_IDS[$i]}" fleet-revoked "$REVOKE_WINDOW_S" >"$PROJECT/fleet-revoked-$i.out" &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || true; done

  revoked_ok=0
  for i in "${!FLEET_IDS[@]}"; do
    out="$(cat "$PROJECT/fleet-revoked-$i.out")"
    line="$(grep -E '^WALK fleet-revoked-' <<<"$out" | tail -1 || true)"
    if [[ "$(field "$line" http)" == 403 && "$(field "$line" refusal)" == credential_revoked ]]; then
      revoked_ok=$((revoked_ok + 1))
    else
      fail_step "fleet-revoked-$((i + 1)) (http=$(field "$line" http) refusal=$(field "$line" refusal))"
    fi
  done
  log "ok   fleet-revoked: $revoked_ok/$FLEET_COUNT refused 403 credential_revoked"
fi
