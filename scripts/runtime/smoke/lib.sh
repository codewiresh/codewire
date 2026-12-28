#!/usr/bin/env bash
# Shared library for scripts/runtime/smoke.sh.
#
# Safety invariants:
#   - Refuses shell tracing (set -x).
#   - Never prints API keys, tokens, or credential material.
#   - Deletes ONLY exact-ID/exact-name scratch resources created by the current
#     phase or run; never deletes standing canary snapshots or unrelated envs.
#   - Classifies 5xx / timeout / panic signals as fatal, never soft-skipped.

SMOKE_LOG_PREFIX="${SMOKE_LOG_PREFIX:-[smoke]}"

smoke_log() {
  printf '%s %s\n' "$SMOKE_LOG_PREFIX" "$*" >&2
}

smoke_die() {
  printf '%s ERROR: %s\n' "$SMOKE_LOG_PREFIX" "$*" >&2
  exit 1
}

smoke_fail_check() {
  local check="$1" failure_class="$2" detail="$3"
  printf '%s FAIL check=%s class=%s\n' "$SMOKE_LOG_PREFIX" "$check" "$failure_class" >&2
  printf '%s ERROR: %s\n' "$SMOKE_LOG_PREFIX" "$detail" >&2
  exit 1
}

smoke_require_cmd() {
  command -v "$1" >/dev/null 2>&1 || smoke_die "missing required command: $1"
}

smoke_require_uint() {
  local name="$1" value="$2"
  [[ "$value" =~ ^[0-9]+$ ]] || smoke_die "$name must be an unsigned integer, got '$value'"
}

smoke_require_pos_int() {
  local name="$1" value="$2"
  [[ "$value" =~ ^[1-9][0-9]*$ ]] || smoke_die "$name must be a positive integer, got '$value'"
}

smoke_shell_quote() {
  printf "'%s'" "${1//\'/\'\\\'\'}"
}

smoke_seconds_now() {
  date +%s
}

smoke_wait_until() {
  local desc="$1" deadline="$2"
  shift 2
  while (( $(smoke_seconds_now) < deadline )); do
    if "$@"; then
      return 0
    fi
    sleep "${SMOKE_POLL_SECONDS:-2}"
  done
  smoke_log "timed out waiting for ${desc}"
  return 1
}

smoke_has_fatal_error_signal() {
  grep -Eiq \
    'HTTP 5[0-9][0-9]|status[=: ]+5[0-9][0-9]|502 Bad Gateway|503 Service Unavailable|504 Gateway|timed out|timeout|stack overflow|panicked at|connection refused' \
    "$@" 2>/dev/null
}

smoke_is_live_fork_unavailable() {
  if smoke_has_fatal_error_signal "$@"; then
    return 1
  fi
  grep -Eiq \
    'live_fork_unavailable|live fork unavailable|failed to capture a live VM checkpoint for the fork|this deployment does not offer hosted live forks' \
    "$@" 2>/dev/null
}

smoke_is_live_checkpoint_unavailable() {
  if smoke_has_fatal_error_signal "$@"; then
    return 1
  fi
  grep -Eiq \
    'live_checkpoint_unavailable|live checkpoint unavailable|the runtime could not capture a live memory checkpoint' \
    "$@" 2>/dev/null
}

smoke_is_hibernate_unavailable() {
  if smoke_has_fatal_error_signal "$@"; then
    return 1
  fi
  grep -Eiq \
    'hibernate_unavailable|hibernate unavailable|hibernation is not supported|hibernation is not enabled|cannot hibernate' \
    "$@" 2>/dev/null
}

smoke_is_volumes_require_metal_v2() {
  local resp_file="$1" http_status="${2:-}"
  if [[ -n "$http_status" && "$http_status" != 400 && "$http_status" != 412 ]]; then
    return 1
  fi
  if smoke_has_fatal_error_signal "$resp_file"; then
    return 1
  fi
  jq -e '
    (.code // "") == "failed_precondition"
    and (
      ((.message // "") | ascii_downcase | contains("volumes_require_metal_v2") or contains("persistent volumes require the metal-v2 runtime"))
      or ((.details // []) | any(.[]; tostring | ascii_downcase | contains("volumes_require_metal_v2")))
    )
  ' "$resp_file" >/dev/null 2>&1
}

smoke_is_egress_enforcement_disabled() {
  if smoke_has_fatal_error_signal "$@"; then
    return 1
  fi
  grep -Eiq \
    'egress.*not enabled|egress.*disabled|hosted egress.*off|policy_unavailable|egress enforcement is not' \
    "$@" 2>/dev/null
}

# Resolve current and N-1 workspace image digests from crates/codewire-workspace-image/src/pin.rs.
smoke_workspace_current_image() {
  local pin_file="$ROOT/crates/codewire-workspace-image/src/pin.rs"
  local pinned=""
  if [[ -r "$pin_file" ]]; then
    pinned="$(sed -n 's/^pub const PUBLIC_IMAGE: &str = "\([^"]*\)";$/\1/p' "$pin_file" | head -n 1)"
  fi
  [[ -n "$pinned" ]] || smoke_die "unable to resolve current workspace image from $pin_file"
  printf '%s' "$pinned"
}

smoke_workspace_previous_image() {
  local pin_file="$ROOT/crates/codewire-workspace-image/src/pin.rs"
  local digest=""
  if [[ -r "$pin_file" ]]; then
    digest="$(awk '
      /pub const PREVIOUS_DIGESTS/ { in_list=1; next }
      in_list && /];/ { exit }
      in_list && /sha256:/ {
        gsub(/^[^"]*"|".*$/, "")
        print
        exit
      }
    ' "$pin_file")"
  fi
  [[ -n "$digest" ]] || smoke_die "unable to resolve previous workspace digest from $pin_file"
  printf 'ghcr.io/codewiresh/workspace@%s' "$digest"
}

smoke_isolation_tier_enum() {
  local tier="${1:-standard}"
  case "$tier" in
    standard | ISOLATION_TIER_STANDARD)
      printf 'ISOLATION_TIER_STANDARD'
      ;;
    confidential | ISOLATION_TIER_CONFIDENTIAL)
      printf 'ISOLATION_TIER_CONFIDENTIAL'
      ;;
    gvisor | ISOLATION_TIER_GVISOR)
      printf 'ISOLATION_TIER_GVISOR'
      ;;
    *)
      smoke_die "unsupported isolation tier '$tier'"
      ;;
  esac
}

smoke_configure_auth() {
  local token="" expected=""
  if [[ "$SMOKE_ENV" == "prod" ]]; then
    token="${CODEWIRE_PROD_SMOKE_API_KEY:-${CODEWIRE_API_KEY:-}}"
    expected="${EXPECTED_CODEWIRE_PROD_SMOKE_USER_EMAIL:-}"
    [[ -n "$token" ]] || smoke_die "CODEWIRE_PROD_SMOKE_API_KEY or CODEWIRE_API_KEY is required"
  else
    if [[ -n "${CODEWIRE_DEV_SMOKE_API_KEY:-}" ]]; then
      token="$CODEWIRE_DEV_SMOKE_API_KEY"
    elif [[ "${ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE:-0}" == "1" && -n "${CODEWIRE_API_KEY:-}" ]]; then
      token="$CODEWIRE_API_KEY"
    elif [[ -n "${CODEWIRE_API_KEY:-}" ]]; then
      token="$CODEWIRE_API_KEY"
    fi
    expected="${EXPECTED_CODEWIRE_SMOKE_USER_EMAIL:-}"
    [[ -n "$token" ]] || smoke_die "CODEWIRE_DEV_SMOKE_API_KEY or CODEWIRE_API_KEY is required"
  fi
  export CODEWIRE_API_KEY="$token"
  SMOKE_EXPECTED_USER_EMAIL="$expected"
}

smoke_cw() {
  local bin="${SMOKE_ACTIVE_CW_BIN:-$SMOKE_CW_BIN}"
  "$bin" --server "$SMOKE_ACTIVE_SERVER_URL" "$@"
}

smoke_cw_timeout() {
  local secs="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout --foreground "$secs" "$SMOKE_ACTIVE_CW_BIN" --server "$SMOKE_ACTIVE_SERVER_URL" "$@"
  else
    "$SMOKE_ACTIVE_CW_BIN" --server "$SMOKE_ACTIVE_SERVER_URL" "$@"
  fi
}

smoke_verify_whoami() {
  local whoami_out email
  smoke_require_cmd "$SMOKE_ACTIVE_CW_BIN"
  smoke_require_cmd jq
  whoami_out="$(smoke_cw_timeout 30 whoami --output json)" || smoke_die "cw whoami failed"
  email="$(jq -r '.email // ""' <<<"$whoami_out")"
  [[ -n "$email" ]] || smoke_die "cw whoami named no user"
  if [[ -n "${SMOKE_EXPECTED_USER_EMAIL:-}" && "$email" != "$SMOKE_EXPECTED_USER_EMAIL" ]]; then
    if [[ "$SMOKE_ENV" == "prod" ]]; then
      smoke_die "cw whoami names another user than EXPECTED_CODEWIRE_PROD_SMOKE_USER_EMAIL"
    else
      smoke_die "cw whoami names another user than EXPECTED_CODEWIRE_SMOKE_USER_EMAIL"
    fi
  fi
  export SMOKE_WHOAMI_EMAIL="$email"
}

# shellcheck disable=SC2034 # Read by sourced phase scripts (volumes_files_oci.sh).
SMOKE_LAST_RPC_HTTP_STATUS=""

smoke_connect_rpc() {
  local service="$1" method="$2" payload_file="$3" out_file="$4"
  local url status token="${CODEWIRE_API_KEY:-}"
  SMOKE_LAST_RPC_HTTP_STATUS=""
  [[ -n "$token" ]] || smoke_die "RPC ${service}/${method} requires CODEWIRE_API_KEY"
  url="${SMOKE_ACTIVE_SERVER_URL%/}/${service}/${method}"
  status="$(
    printf 'header = "Authorization: Bearer %s"\n' "$token" |
      curl --disable --config - --silent --show-error \
        --connect-timeout 15 --max-time 120 \
        -X POST \
        -H 'Content-Type: application/json' \
        -H 'Connect-Protocol-Version: 1' \
        --data-binary "@${payload_file}" \
        --output "$out_file" \
        --write-out '%{http_code}' \
        "$url"
  )" || return 1
  # shellcheck disable=SC2034 # Read by sourced phase scripts.
  SMOKE_LAST_RPC_HTTP_STATUS="$status"
  [[ "$status" == 200 ]]
}

# Per-phase scratch resource trackers (used inside each phase subshell).
declare -a SMOKE_CREATED_ENVS=()
declare -a SMOKE_CREATED_SNAPSHOTS=()
declare -a SMOKE_CREATED_CHECKPOINTS=()
declare -a SMOKE_CREATED_VOLUMES=()
declare -a SMOKE_CREATED_POLICIES=()
declare -a SMOKE_CREATED_PROFILES=()
SMOKE_PHASE_ORG_ID=""

smoke_track_env() {
  local env_id="$1"
  [[ -n "$env_id" ]] && SMOKE_CREATED_ENVS+=("$env_id")
}

smoke_track_snapshot() {
  local snap_id="$1"
  [[ -n "$snap_id" ]] && SMOKE_CREATED_SNAPSHOTS+=("$snap_id")
}

smoke_track_checkpoint() {
  local env_id="$1" ckpt_id="$2"
  [[ -n "$env_id" && -n "$ckpt_id" ]] && SMOKE_CREATED_CHECKPOINTS+=("${env_id}|${ckpt_id}")
}

smoke_track_volume() {
  local vol_id="$1"
  [[ -n "$vol_id" ]] && SMOKE_CREATED_VOLUMES+=("$vol_id")
}

smoke_track_policy() {
  local pol_name="$1"
  [[ -n "$pol_name" ]] && SMOKE_CREATED_POLICIES+=("$pol_name")
}

smoke_track_profile() {
  local prof_id="$1"
  [[ -n "$prof_id" ]] && SMOKE_CREATED_PROFILES+=("$prof_id")
}

smoke_cleanup_tracked() {
  if [[ "${SMOKE_KEEP_ENV:-0}" == "1" ]]; then
    return 0
  fi
  local rc=0 idx item env_id ckpt_id del_req del_resp

  # Delete checkpoints first (scoped to environments).
  for ((idx = ${#SMOKE_CREATED_CHECKPOINTS[@]} - 1; idx >= 0; idx--)); do
    item="${SMOKE_CREATED_CHECKPOINTS[$idx]}"
    [[ -n "$item" ]] || continue
    env_id="${item%%|*}"
    ckpt_id="${item#*|}"
    smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud checkpoint rm "$ckpt_id" --env "$env_id" >/dev/null 2>&1 || rc=1
  done
  SMOKE_CREATED_CHECKPOINTS=()

  # Delete scratch sandboxes by exact ID.
  for ((idx = ${#SMOKE_CREATED_ENVS[@]} - 1; idx >= 0; idx--)); do
    item="${SMOKE_CREATED_ENVS[$idx]}"
    [[ -n "$item" ]] || continue
    smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud rm "$item" --yes >/dev/null 2>&1 || rc=1
  done
  SMOKE_CREATED_ENVS=()

  # Delete scratch snapshots (never standing canary snapshots, which are not tracked here).
  for ((idx = ${#SMOKE_CREATED_SNAPSHOTS[@]} - 1; idx >= 0; idx--)); do
    item="${SMOKE_CREATED_SNAPSHOTS[$idx]}"
    [[ -n "$item" ]] || continue
    smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud snapshot rm "$item" >/dev/null 2>&1 || rc=1
  done
  SMOKE_CREATED_SNAPSHOTS=()

  # Delete scratch volumes after their sandboxes are gone.
  if [[ "${#SMOKE_CREATED_VOLUMES[@]}" -gt 0 && -n "${SMOKE_PHASE_ORG_ID:-}" ]]; then
    for ((idx = ${#SMOKE_CREATED_VOLUMES[@]} - 1; idx >= 0; idx--)); do
      item="${SMOKE_CREATED_VOLUMES[$idx]}"
      [[ -n "$item" ]] || continue
      del_req="$SMOKE_PHASE_TMP/cleanup-vol-${idx}.req.json"
      del_resp="$SMOKE_PHASE_TMP/cleanup-vol-${idx}.resp.json"
      jq -n --arg org "$SMOKE_PHASE_ORG_ID" --arg vol "$item" \
        '{orgId: $org, volumeId: $vol}' >"$del_req"
      smoke_connect_rpc codewire.v1.VolumeService DeleteVolume "$del_req" "$del_resp" || rc=1
    done
  fi
  SMOKE_CREATED_VOLUMES=()

  # Delete disposable network policies after environments using them are removed.
  for ((idx = ${#SMOKE_CREATED_POLICIES[@]} - 1; idx >= 0; idx--)); do
    item="${SMOKE_CREATED_POLICIES[$idx]}"
    [[ -n "$item" ]] || continue
    smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud policy delete "$item" >/dev/null 2>&1 || rc=1
  done
  SMOKE_CREATED_POLICIES=()

  # Delete disposable credential profiles.
  for ((idx = ${#SMOKE_CREATED_PROFILES[@]} - 1; idx >= 0; idx--)); do
    item="${SMOKE_CREATED_PROFILES[$idx]}"
    [[ -n "$item" ]] || continue
    smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud credentials delete-profile "$item" --yes >/dev/null 2>&1 || rc=1
  done
  SMOKE_CREATED_PROFILES=()

  return "$rc"
}

smoke_region_flags() {
  if [[ -n "${SMOKE_ACTIVE_REGION:-}" ]]; then
    printf '%s\n' --region "$SMOKE_ACTIVE_REGION"
  fi
}

smoke_wait_env_running() {
  local env_id="$1"
  local deadline info state error_reason
  deadline=$(( $(smoke_seconds_now) + SMOKE_TIMEOUT_SECONDS ))
  info="$SMOKE_PHASE_TMP/env-info-${env_id}.json"

  while (( $(smoke_seconds_now) < deadline )); do
    if smoke_cw_timeout 30 --cloud info "$env_id" --output json >"$info" 2>/dev/null; then
      state="$(jq -r '.state // empty' "$info" 2>/dev/null || true)"
      error_reason="$(jq -r '(.error_reason // "") | gsub("^\\s+|\\s+$"; "")' "$info" 2>/dev/null || true)"
      if [[ -n "$error_reason" ]]; then
        sed 's/[[:cntrl:]]//g' "$info" >&2 || true
        smoke_die "environment $env_id entered error state: $error_reason"
      fi
      if [[ "$state" == "running" ]]; then
        return 0
      fi
    fi
    sleep "$SMOKE_POLL_SECONDS"
  done
  sed 's/[[:cntrl:]]//g' "$info" >&2 || true
  smoke_die "environment $env_id did not reach running within ${SMOKE_TIMEOUT_SECONDS}s"
}

smoke_wait_env_state() {
  local env_id="$1" target_state="$2"
  local deadline info state suspended_at
  deadline=$(( $(smoke_seconds_now) + SMOKE_TIMEOUT_SECONDS ))
  info="$SMOKE_PHASE_TMP/env-state-${env_id}.json"

  while (( $(smoke_seconds_now) < deadline )); do
    if smoke_cw_timeout 30 --cloud info "$env_id" --output json >"$info" 2>/dev/null; then
      state="$(jq -r '.state // empty' "$info" 2>/dev/null || true)"
      suspended_at="$(jq -r '.suspended_at // empty' "$info" 2>/dev/null || true)"
      case "$target_state" in
        suspended)
          if [[ "$state" == "suspended" || ( "$state" == "running" && -n "$suspended_at" ) ]]; then
            return 0
          fi
          ;;
        running)
          if [[ "$state" == "running" && -z "$suspended_at" ]]; then
            return 0
          fi
          ;;
        stopped)
          if [[ "$state" == "stopped" || "$state" == "hibernated" ]]; then
            return 0
          fi
          ;;
        *)
          if [[ "$state" == "$target_state" ]]; then
            return 0
          fi
          ;;
      esac
    fi
    sleep "$SMOKE_POLL_SECONDS"
  done
  smoke_die "environment $env_id did not reach state '$target_state' within ${SMOKE_TIMEOUT_SECONDS}s"
}

smoke_exec_in_env() {
  local env_id="$1" script="$2"
  smoke_cw_timeout "$SMOKE_EXEC_TIMEOUT_SECONDS" --cloud exec --in "$env_id" -- sh -lc "$script"
}

smoke_create_env() {
  local name="$1" out_var="$2"
  shift 2
  local out_file="$SMOKE_PHASE_TMP/create-${name}.json"
  local err_file="$SMOKE_PHASE_TMP/create-${name}.err"
  local env_id
  local -a extra_args=("$@")
  if [[ -n "${SMOKE_ACTIVE_REGION:-}" ]]; then
    extra_args+=(--region "$SMOKE_ACTIVE_REGION")
  fi

  if ! smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud create \
      --no-file \
      --no-profile \
      --no-network \
      --name "$name" \
      --ttl "$SMOKE_TTL" \
      --yes \
      --output json \
      "${extra_args[@]}" >"$out_file" 2>"$err_file"; then
    sed 's/[[:cntrl:]]//g' "$out_file" "$err_file" >&2 || true
    smoke_die "cw create failed for $name"
  fi
  env_id="$(jq -er '.id | select(type == "string" and test("^[A-Za-z0-9-]+$"))' "$out_file")" || {
    sed 's/[[:cntrl:]]//g' "$out_file" "$err_file" >&2 || true
    smoke_die "cw create returned invalid id for $name"
  }
  smoke_track_env "$env_id"
  printf -v "$out_var" '%s' "$env_id"
}

smoke_env_org_id() {
  local env_id="$1"
  local info="$SMOKE_PHASE_TMP/org-info-${env_id}.json"
  smoke_cw_timeout 30 --cloud info "$env_id" --output json >"$info" ||
    smoke_die "failed to inspect environment $env_id for org_id"
  jq -er '.org_id | select(type == "string" and length > 0)' "$info" ||
    smoke_die "environment $env_id info missing org_id"
}

# Full-rootfs marker set covering all 7 required paths:
#   /workspace, /home/codewire, /etc, /opt, /root, /newdir, /usr/local/bin

smoke_write_full_rootfs_markers() {
  local env_id="$1" token="$2"
  local q_token script
  q_token="$(smoke_shell_quote "$token")"
  script="set -eu
mkdir -p /workspace /home/codewire /etc /opt/cw-smoke /root /newdir /usr/local/bin
printf '%s\n' ${q_token} > /workspace/.cw-smoke-marker
printf '%s\n' ${q_token} > /home/codewire/.cw-smoke-marker
printf '%s\n' ${q_token} > /etc/cw-smoke-marker
printf '%s\n' ${q_token} > /opt/cw-smoke/marker
printf '%s\n' ${q_token} > /root/.cw-smoke-marker
printf '%s\n' ${q_token} > /newdir/cw-smoke-marker
printf '#!/bin/sh\nprintf \"%%s\\n\" %s\n' ${q_token} > /usr/local/bin/cw-smoke-marker
chmod 0755 /usr/local/bin/cw-smoke-marker
sync"
  smoke_exec_in_env "$env_id" "$script" >/dev/null ||
    smoke_die "failed to write full-rootfs markers in $env_id"
}

smoke_verify_full_rootfs_markers() {
  local env_id="$1" expected="$2" context="$3"
  local q_expected script
  q_expected="$(smoke_shell_quote "$expected")"
  script="set -eu
for p in /workspace/.cw-smoke-marker /home/codewire/.cw-smoke-marker /etc/cw-smoke-marker /opt/cw-smoke/marker /root/.cw-smoke-marker /newdir/cw-smoke-marker; do
  if [ ! -f \"\$p\" ]; then
    printf 'MISSING:%s\n' \"\$p\" >&2
    exit 1
  fi
  got=\"\$(cat \"\$p\")\"
  if [ \"\$got\" != ${q_expected} ]; then
    printf 'MISMATCH:%s:got=%s\n' \"\$p\" \"\$got\" >&2
    exit 1
  fi
done
if [ ! -x /usr/local/bin/cw-smoke-marker ]; then
  printf 'MISSING_EXEC:/usr/local/bin/cw-smoke-marker\n' >&2
  exit 1
fi
got_bin=\"\$(/usr/local/bin/cw-smoke-marker)\"
if [ \"\$got_bin\" != ${q_expected} ]; then
  printf 'MISMATCH:/usr/local/bin/cw-smoke-marker:got=%s\n' \"\$got_bin\" >&2
  exit 1
fi
printf 'markers-ok\n'"
  smoke_exec_in_env "$env_id" "$script" >/dev/null ||
    smoke_die "full-rootfs marker verification failed (${context}) in $env_id"
}
