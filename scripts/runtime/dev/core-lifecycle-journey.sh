#!/usr/bin/env bash
# Core customer lifecycle smoke phase for Dev acceptance.
#
# Exercises Tier 1 customer flows against the active fresh disposable Sandbox
# and cleans up every scratch resource by exact ID on EXIT:
#   1. Snapshot + ForkEnvironment (CreateSnapshot, ListSnapshots,
#      ForkEnvironment, verify persisted file and command exec in fork,
#      DeleteSnapshot)
#   2. Pause + Resume (SuspendEnvironment, ResumeEnvironment, verify file)
#      AND VM Checkpoint + Restore (CreateCheckpoint, ListCheckpoints,
#      RestoreCheckpoint, verify reverted state, DeleteCheckpoint)
#   3. Persistent Volumes (CreateVolume, attach to sandbox A, write marker,
#      detach via sandbox A deletion, reattach to sandbox B, verify marker,
#      detach and DeleteVolume)
#   4. FileService (upload via cw cp, StatFile, ListFiles, download via cw cp,
#      verify byte equality)
#   5. Custom OCI image boot (create sandbox with SMOKE_CORE_LIFECYCLE_OCI_IMAGE,
#      verify command execution, delete)

CORE_LIFECYCLE_SOURCE_ENV_ID=""
CORE_LIFECYCLE_ORG_ID=""
CORE_LIFECYCLE_SNAPSHOT_ID=""
CORE_LIFECYCLE_SNAPSHOT_NAME=""
CORE_LIFECYCLE_FORK_ID=""
CORE_LIFECYCLE_FORK_NAME=""
CORE_LIFECYCLE_CHECKPOINT_ID=""
CORE_LIFECYCLE_CHECKPOINT_NAME=""
CORE_LIFECYCLE_VOLUME_ID=""
CORE_LIFECYCLE_VOLUME_NAME=""
CORE_LIFECYCLE_VOL_ENV_A_ID=""
CORE_LIFECYCLE_VOL_ENV_A_NAME=""
CORE_LIFECYCLE_VOL_ENV_B_ID=""
CORE_LIFECYCLE_VOL_ENV_B_NAME=""
CORE_LIFECYCLE_OCI_ENV_ID=""
CORE_LIFECYCLE_OCI_NAME=""
CORE_LIFECYCLE_ACTIVE=0
CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS=""

core_lifecycle_connect_rpc() {
  local service="$1" method="$2" payload_file="$3" out_file="$4"
  local url status token="${CODEWIRE_API_KEY:-}"
  CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS=""
  [[ -n "$token" ]] || die "core-lifecycle RPC ${service}/${method} requires CODEWIRE_API_KEY"
  url="${CODEWIRE_SERVER_URL%/}/${service}/${method}"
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
  CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS="$status"
  [[ "$status" == 200 ]]
}

core_lifecycle_wait_env_running() {
  local target_id="$1" saved_env="$ENV_ID" rc=0
  ENV_ID="$target_id"
  wait_environment || rc=$?
  if [[ "$rc" == 0 ]]; then
    wait_for_cw_run || rc=$?
  fi
  ENV_ID="$saved_env"
  return "$rc"
}

core_lifecycle_run_in_env() {
  local target_id="$1" script="$2" saved_env="$ENV_ID" rc=0
  ENV_ID="$target_id"
  run_cw_session_script "$script" || rc=$?
  ENV_ID="$saved_env"
  return "$rc"
}

core_lifecycle_delete_env_by_id() {
  local target_id="$1" label="$2"
  [[ -n "$target_id" ]] || return 0
  log "core-lifecycle: deleting ${label} environment ${target_id}"
  cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud rm --yes "$target_id" >/dev/null 2>&1 || {
    log "core-lifecycle: removal request failed for ${label} environment ${target_id}"
    return 1
  }
  return 0
}

core_lifecycle_volume_is_available() {
  local payload="$TMPDIR_SMOKE/core-lifecycle-vol-get.req.json"
  local resp="$TMPDIR_SMOKE/core-lifecycle-vol-get.resp.json"
  jq -n --arg org "$CORE_LIFECYCLE_ORG_ID" --arg vol "$CORE_LIFECYCLE_VOLUME_ID" \
    '{orgId: $org, volumeId: $vol}' >"$payload"
  core_lifecycle_connect_rpc codewire.v1.VolumeService GetVolume "$payload" "$resp" || return 1
  jq -e '.volume.state == "VOLUME_STATE_AVAILABLE"' "$resp" >/dev/null 2>&1
}

core_lifecycle_wait_volume_available() {
  wait_until "volume $CORE_LIFECYCLE_VOLUME_ID available" \
    "$(($(seconds_now) + SMOKE_TIMEOUT_SECONDS))" \
    core_lifecycle_volume_is_available
}

core_lifecycle_isolation_tier_enum() {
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
      die "core-lifecycle: unsupported SMOKE_ISOLATION_TIER '$tier'"
      ;;
  esac
}

core_lifecycle_is_volumes_require_metal_v2() {
  local resp_file="$1" http_status="${2:-}"
  # Connect protocol maps failed_precondition to HTTP 400 (some proxies/REST paths use 412).
  if [[ -n "$http_status" && "$http_status" != 400 && "$http_status" != 412 ]]; then
    return 1
  fi
  if core_lifecycle_has_fatal_error_signal "$resp_file" "$resp_file"; then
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

core_lifecycle_workspace_pinned_image() {
  local repo_root="${ROOT:-}" pin_script pin_file pinned=""
  if [[ -z "$repo_root" ]]; then
    repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
  fi
  pin_script="$repo_root/scripts/ci/images/workspace-image-pin.py"
  pin_file="$repo_root/crates/codewire-workspace-image/src/pin.rs"
  if [[ -r "$pin_script" ]] && command -v python3 >/dev/null 2>&1; then
    pinned="$(python3 "$pin_script" show 2>/dev/null | jq -er '."public-image" // empty' 2>/dev/null || true)"
  fi
  if [[ -z "$pinned" && -r "$pin_file" ]]; then
    pinned="$(sed -n 's/^pub const PUBLIC_IMAGE: &str = "\([^"]*\)";$/\1/p' "$pin_file" | head -n 1)"
  fi
  [[ -n "$pinned" ]] || die "core-lifecycle: unable to resolve pinned workspace image from $pin_script or $pin_file"
  printf '%s' "$pinned"
}

core_lifecycle_volume_env_image() {
  local raw="${SMOKE_IMAGE:-workspace}"
  case "$raw" in
    "" | workspace)
      core_lifecycle_workspace_pinned_image
      ;;
    workspace:*)
      printf 'ghcr.io/codewiresh/%s' "$raw"
      ;;
    workspace@*)
      printf 'ghcr.io/codewiresh/%s' "$raw"
      ;;
    *)
      printf '%s' "$raw"
      ;;
  esac
}

core_lifecycle_create_volume_env() {
  local name="$1" mount_path="$2" out_var="$3" allow_metal_v2_gate="${4:-0}"
  local payload="$TMPDIR_SMOKE/core-lifecycle-vol-env-${name}.req.json"
  local resp="$TMPDIR_SMOKE/core-lifecycle-vol-env-${name}.resp.json"
  local tier_enum resolved_image created_id rpc_rc=0 rpc_status="" rpc_body=""

  tier_enum="$(core_lifecycle_isolation_tier_enum "$SMOKE_ISOLATION_TIER")"
  resolved_image="$(core_lifecycle_volume_env_image)"
  jq -n \
    --arg org "$CORE_LIFECYCLE_ORG_ID" \
    --arg name "$name" \
    --arg image "$resolved_image" \
    --arg tier "$tier_enum" \
    --arg vol "$CORE_LIFECYCLE_VOLUME_ID" \
    --arg mount "$mount_path" \
    --argjson cpu "$SMOKE_CPU" \
    --argjson mem "$SMOKE_MEMORY" \
    --argjson disk "$SMOKE_DISK" \
    '{
      orgId: $org,
      name: $name,
      isolationTier: $tier,
      projectSpec: {
        schemaVersion: 1,
        image: $image,
        workingDirectory: "/workspace",
        resources: {
          cpuMillicores: $cpu,
          memoryMib: $mem,
          diskGib: $disk
        }
      },
      ttlSeconds: 3600,
      volumes: [{volumeId: $vol, mountPath: $mount, readOnly: false}]
    }' >"$payload"
  : >"$resp"
  core_lifecycle_connect_rpc codewire.v1.EnvironmentService CreateEnvironment "$payload" "$resp" || rpc_rc=$?
  if [[ "$rpc_rc" != 0 ]]; then
    rpc_status="${CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS:-}"
    if [[ "$allow_metal_v2_gate" == 1 ]] && core_lifecycle_is_volumes_require_metal_v2 "$resp" "$rpc_status"; then
      return 2
    fi
    if [[ -s "$resp" ]]; then
      rpc_body="$(tr '\r\n' ' ' <"$resp" | cut -c1-300)"
    fi
    die "core-lifecycle: CreateEnvironment with volume $CORE_LIFECYCLE_VOLUME_ID failed for $name (http=${rpc_status:-unknown}, body=${rpc_body:-empty})"
  fi
  created_id="$(jq -er --arg name "$name" '
    (.environment // .) | select(.name == $name) | .id
    | select(type == "string" and test("^[A-Za-z0-9-]+$"))
  ' "$resp")" || die "core-lifecycle: CreateEnvironment response missing valid id for $name"
  printf -v "$out_var" '%s' "$created_id"
}

core_lifecycle_has_fatal_error_signal() {
  local err_file="$1" out_file="$2"
  grep -Eiq \
    'HTTP 5[0-9][0-9]|status[=: ]+5[0-9][0-9]|502 Bad Gateway|503 Service Unavailable|504 Gateway|timed out|timeout|stack overflow|panicked at|connection refused' \
    "$err_file" "$out_file" 2>/dev/null
}

core_lifecycle_is_live_fork_unavailable() {
  local err_file="$1" out_file="$2"
  if core_lifecycle_has_fatal_error_signal "$err_file" "$out_file"; then
    return 1
  fi
  grep -Eiq \
    'live_fork_unavailable|live fork unavailable|failed to capture a live VM checkpoint for the fork|this deployment does not offer hosted live forks' \
    "$err_file" "$out_file" 2>/dev/null
}

core_lifecycle_is_live_checkpoint_unavailable() {
  local err_file="$1" out_file="$2"
  if core_lifecycle_has_fatal_error_signal "$err_file" "$out_file"; then
    return 1
  fi
  grep -Eiq \
    'live_checkpoint_unavailable|live checkpoint unavailable|the runtime could not capture a live memory checkpoint' \
    "$err_file" "$out_file" 2>/dev/null
}

# 1. CreateSnapshot + ListSnapshots + ForkEnvironment + DeleteSnapshot
run_core_lifecycle_snapshot_fork() {
  local id="$1" source="$ENV_ID"
  local marker_path="/workspace/.cw-core-lifecycle-fork-marker"
  local marker_val="fork-marker-${id}"
  local snap_out="$TMPDIR_SMOKE/core-lifecycle-snapshot.json"
  local snap_ls="$TMPDIR_SMOKE/core-lifecycle-snapshots.json"
  local fork_out="$TMPDIR_SMOKE/core-lifecycle-fork.json"
  local fork_err="$TMPDIR_SMOKE/core-lifecycle-fork.err"
  local fork_info="$TMPDIR_SMOKE/core-lifecycle-fork-info.json"
  local snap_id fork_id failed_fork_id fork_rc

  log "core-lifecycle: exercising CreateSnapshot, ListSnapshots, ForkEnvironment, DeleteSnapshot"
  run_cw_session_script "printf '%s\n' $(shell_quote "$marker_val") > $(shell_quote "$marker_path") && sync"

  CORE_LIFECYCLE_SNAPSHOT_NAME="core-snap-${id}"
  cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud snapshot create "$source" \
    --name "$CORE_LIFECYCLE_SNAPSHOT_NAME" --output json >"$snap_out" ||
    die "core-lifecycle: CreateSnapshot failed"
  snap_id="$(jq -er --arg name "$CORE_LIFECYCLE_SNAPSHOT_NAME" --arg source "$source" '
    select(.name == $name and .source_environment_id == $source and .state == "ready")
    | .id | select(type == "string" and test("^[A-Za-z0-9-]+$"))
  ' "$snap_out")" || die "core-lifecycle: CreateSnapshot receipt invalid"
  CORE_LIFECYCLE_SNAPSHOT_ID="$snap_id"

  cw_with_timeout 60 --cloud snapshot ls --output json >"$snap_ls" ||
    die "core-lifecycle: ListSnapshots failed"
  jq -e --arg id "$snap_id" --arg name "$CORE_LIFECYCLE_SNAPSHOT_NAME" --arg source "$source" '
    type == "array"
    and any(.[]; .id == $id and .name == $name and .source_environment_id == $source)
  ' "$snap_ls" >/dev/null || die "core-lifecycle: ListSnapshots did not return created snapshot $snap_id"

  CORE_LIFECYCLE_FORK_NAME="core-fork-${id}"
  : >"$fork_out"
  : >"$fork_err"
  fork_rc=0
  cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud fork "$source" \
    --name "$CORE_LIFECYCLE_FORK_NAME" --no-network --ttl "$SMOKE_TTL" --yes --output json \
    >"$fork_out" 2>"$fork_err" || fork_rc=$?

  if [[ "$fork_rc" == 0 ]]; then
    fork_id="$(jq -er --arg name "$CORE_LIFECYCLE_FORK_NAME" --arg source "$source" '
      select(.name == $name and .source_environment_id == $source)
      | .id | select(type == "string" and test("^[A-Za-z0-9-]+$") and . != $source)
    ' "$fork_out")" || die "core-lifecycle: ForkEnvironment receipt invalid"
    CORE_LIFECYCLE_FORK_ID="$fork_id"

    core_lifecycle_wait_env_running "$fork_id" ||
      die "core-lifecycle: forked sandbox $fork_id failed to reach running exec state"
    core_lifecycle_run_in_env "$fork_id" "
set -eu
got=\"\$(cat $(shell_quote "$marker_path"))\"
[ \"\$got\" = $(shell_quote "$marker_val") ]
printf 'fork-exec-ok\n'
" || die "core-lifecycle: forked sandbox $fork_id did not see persisted marker or failed exec"

    core_lifecycle_delete_env_by_id "$fork_id" "fork" ||
      die "core-lifecycle: failed to delete fork sandbox $fork_id"
    CORE_LIFECYCLE_FORK_ID=""
  else
    if ! core_lifecycle_is_live_fork_unavailable "$fork_err" "$fork_out"; then
      [[ ! -s "$fork_err" ]] || cat "$fork_err" >&2
      die "core-lifecycle: ForkEnvironment failed"
    fi
    log "core-lifecycle: live ForkEnvironment unavailable on this runtime; verifying source health and falling back to snapshot clone"
    wait_environment
    wait_for_cw_run

    failed_fork_id=""
    if cw_with_timeout 30 --cloud info "$CORE_LIFECYCLE_FORK_NAME" --output json >"$fork_info" 2>/dev/null; then
      failed_fork_id="$(jq -r --arg name "$CORE_LIFECYCLE_FORK_NAME" '
        select(.name == $name) | .id | select(type == "string" and test("^[A-Za-z0-9-]+$"))
      ' "$fork_info" 2>/dev/null || true)"
    fi
    if [[ -n "$failed_fork_id" ]]; then
      CORE_LIFECYCLE_FORK_ID="$failed_fork_id"
      core_lifecycle_delete_env_by_id "$failed_fork_id" "failed-fork" ||
        die "core-lifecycle: failed to delete failed fork sandbox $failed_fork_id"
      CORE_LIFECYCLE_FORK_ID=""
    fi

    cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud create \
      --name "$CORE_LIFECYCLE_FORK_NAME" \
      --snapshot "$snap_id" \
      --no-file --no-profile --no-network \
      --ttl "$SMOKE_TTL" --yes --output json >"$fork_out" ||
      die "core-lifecycle: snapshot clone create failed from snapshot $snap_id"
    fork_id="$(jq -er --arg name "$CORE_LIFECYCLE_FORK_NAME" --arg source "$source" '
      select(.name == $name)
      | .id | select(type == "string" and test("^[A-Za-z0-9-]+$") and . != $source)
    ' "$fork_out")" || die "core-lifecycle: snapshot clone create receipt invalid"
    CORE_LIFECYCLE_FORK_ID="$fork_id"

    core_lifecycle_wait_env_running "$fork_id" ||
      die "core-lifecycle: snapshot clone sandbox $fork_id failed to reach running exec state"
    core_lifecycle_run_in_env "$fork_id" "
set -eu
got=\"\$(cat $(shell_quote "$marker_path"))\"
[ \"\$got\" = $(shell_quote "$marker_val") ]
printf 'fork-exec-ok\n'
" || die "core-lifecycle: snapshot clone sandbox $fork_id did not see persisted marker or failed exec"

    core_lifecycle_delete_env_by_id "$fork_id" "snapshot-clone" ||
      die "core-lifecycle: failed to delete snapshot clone sandbox $fork_id"
    CORE_LIFECYCLE_FORK_ID=""
  fi

  cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud snapshot rm "$snap_id" >/dev/null ||
    die "core-lifecycle: DeleteSnapshot failed for $snap_id"
  CORE_LIFECYCLE_SNAPSHOT_ID=""
  log "core-lifecycle: snapshot + ForkEnvironment roundtrip passed"
}

# 2. Pause/Resume (SuspendEnvironment/ResumeEnvironment) AND CreateCheckpoint/RestoreCheckpoint
run_core_lifecycle_pause_and_checkpoint() {
  local id="$1" source="$ENV_ID"
  local pause_path="/workspace/.cw-core-lifecycle-pause-marker"
  local pause_val="pause-marker-${id}"
  local ckpt_path="/workspace/.cw-core-lifecycle-ckpt-marker"
  local ckpt_before="ckpt-before-${id}"
  local ckpt_after="ckpt-after-${id}"
  local ckpt_out="$TMPDIR_SMOKE/core-lifecycle-checkpoint.json"
  local ckpt_err="$TMPDIR_SMOKE/core-lifecycle-checkpoint.err"
  local ckpt_ls="$TMPDIR_SMOKE/core-lifecycle-checkpoints.json"
  local ckpt_restore="$TMPDIR_SMOKE/core-lifecycle-checkpoint-restore.json"
  local ckpt_id failed_ckpt_id ckpt_rc

  log "core-lifecycle: exercising Pause/Resume (SuspendEnvironment + ResumeEnvironment)"
  run_cw_session_script "printf '%s\n' $(shell_quote "$pause_val") > $(shell_quote "$pause_path") && sync"
  cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud suspend "$source" >/dev/null ||
    die "core-lifecycle: SuspendEnvironment failed"
  cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud resume "$source" >/dev/null ||
    die "core-lifecycle: ResumeEnvironment failed"
  wait_environment
  wait_for_cw_run
  run_cw_session_script "
set -eu
got=\"\$(cat $(shell_quote "$pause_path"))\"
[ \"\$got\" = $(shell_quote "$pause_val") ]
" || die "core-lifecycle: workspace state did not survive Pause/Resume"
  log "core-lifecycle: Pause/Resume roundtrip passed"

  log "core-lifecycle: exercising CreateCheckpoint, ListCheckpoints, RestoreCheckpoint, DeleteCheckpoint"
  run_cw_session_script "printf '%s\n' $(shell_quote "$ckpt_before") > $(shell_quote "$ckpt_path") && sync"
  CORE_LIFECYCLE_CHECKPOINT_NAME="core-ckpt-${id}"
  : >"$ckpt_out"
  : >"$ckpt_err"
  ckpt_rc=0
  cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud checkpoint create "$source" \
    --name "$CORE_LIFECYCLE_CHECKPOINT_NAME" --output json \
    >"$ckpt_out" 2>"$ckpt_err" || ckpt_rc=$?

  if [[ "$ckpt_rc" == 0 ]]; then
    ckpt_id="$(jq -er --arg name "$CORE_LIFECYCLE_CHECKPOINT_NAME" --arg source "$source" '
      select(.name == $name and .source_environment_id == $source)
      | .id | select(type == "string" and test("^[A-Za-z0-9-]+$"))
    ' "$ckpt_out")" || die "core-lifecycle: CreateCheckpoint receipt invalid"
    CORE_LIFECYCLE_CHECKPOINT_ID="$ckpt_id"

    cw_with_timeout 60 --cloud checkpoint ls --env "$source" --output json >"$ckpt_ls" ||
      die "core-lifecycle: ListCheckpoints failed"
    jq -e --arg id "$ckpt_id" --arg name "$CORE_LIFECYCLE_CHECKPOINT_NAME" '
      type == "array" and any(.[]; .id == $id and .name == $name)
    ' "$ckpt_ls" >/dev/null || die "core-lifecycle: ListCheckpoints missing checkpoint $ckpt_id"

    run_cw_session_script "printf '%s\n' $(shell_quote "$ckpt_after") > $(shell_quote "$ckpt_path") && sync"
    cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud checkpoint restore "$ckpt_id" \
      --env "$source" --allow-cold-fallback --yes --output json >"$ckpt_restore" ||
      die "core-lifecycle: RestoreCheckpoint failed"
    wait_environment
    wait_for_cw_run
    run_cw_session_script "
set -eu
got=\"\$(cat $(shell_quote "$ckpt_path"))\"
[ \"\$got\" = $(shell_quote "$ckpt_before") ]
" || die "core-lifecycle: RestoreCheckpoint did not revert marker to pre-checkpoint state"

    cw_with_timeout 60 --cloud checkpoint rm "$ckpt_id" --env "$source" >/dev/null ||
      die "core-lifecycle: DeleteCheckpoint failed for $ckpt_id"
    CORE_LIFECYCLE_CHECKPOINT_ID=""
    log "core-lifecycle: CreateCheckpoint + RestoreCheckpoint roundtrip passed"
  else
    if ! core_lifecycle_is_live_checkpoint_unavailable "$ckpt_err" "$ckpt_out"; then
      [[ ! -s "$ckpt_err" ]] || cat "$ckpt_err" >&2
      die "core-lifecycle: CreateCheckpoint failed"
    fi
    log "core-lifecycle: live CreateCheckpoint unavailable on this runtime; verifying source health and cleaning up failed checkpoint if present"
    wait_environment
    wait_for_cw_run

    failed_ckpt_id=""
    if cw_with_timeout 60 --cloud checkpoint ls --env "$source" --output json >"$ckpt_ls" 2>/dev/null; then
      failed_ckpt_id="$(jq -r --arg name "$CORE_LIFECYCLE_CHECKPOINT_NAME" '
        if type == "array" then
          (.[] | select(.name == $name) | .id | select(type == "string" and test("^[A-Za-z0-9-]+$")))
        else
          empty
        end
      ' "$ckpt_ls" 2>/dev/null | head -n 1 || true)"
    fi
    if [[ -n "$failed_ckpt_id" ]]; then
      CORE_LIFECYCLE_CHECKPOINT_ID="$failed_ckpt_id"
      cw_with_timeout 60 --cloud checkpoint rm "$failed_ckpt_id" --env "$source" >/dev/null ||
        die "core-lifecycle: failed to delete failed checkpoint $failed_ckpt_id"
      CORE_LIFECYCLE_CHECKPOINT_ID=""
    fi
    log "core-lifecycle: Pause/Resume passed; live CreateCheckpoint unavailable on this runtime"
  fi
}

# 3. Volume create + attach + write marker + detach + reattach + verify + delete
run_core_lifecycle_volume() {
  local id="$1"
  local mount_path="${SMOKE_CORE_LIFECYCLE_VOLUME_MOUNT_PATH:-/mnt/smoke-vol}"
  local size_gib="${SMOKE_CORE_LIFECYCLE_VOLUME_SIZE_GIB:-1}"
  local marker_path="${mount_path}/.cw-core-lifecycle-vol-marker"
  local marker_val="vol-marker-${id}"
  local create_req="$TMPDIR_SMOKE/core-lifecycle-vol-create.req.json"
  local create_resp="$TMPDIR_SMOKE/core-lifecycle-vol-create.resp.json"
  local del_req="$TMPDIR_SMOKE/core-lifecycle-vol-del.req.json"
  local del_resp="$TMPDIR_SMOKE/core-lifecycle-vol-del.resp.json"
  local vol_id vol_create_rc=0

  require_uint SMOKE_CORE_LIFECYCLE_VOLUME_SIZE_GIB "$size_gib"
  log "core-lifecycle: exercising persistent volume create, attach, detach, reattach, delete"
  CORE_LIFECYCLE_VOLUME_NAME="core-vol-${id}"
  jq -n --arg org "$CORE_LIFECYCLE_ORG_ID" --arg name "$CORE_LIFECYCLE_VOLUME_NAME" --argjson size "$size_gib" \
    '{orgId: $org, name: $name, sizeGib: $size}' >"$create_req"
  core_lifecycle_connect_rpc codewire.v1.VolumeService CreateVolume "$create_req" "$create_resp" ||
    die "core-lifecycle: CreateVolume failed"
  vol_id="$(jq -er --arg name "$CORE_LIFECYCLE_VOLUME_NAME" '
    .volume | select(.name == $name) | .id | select(type == "string" and test("^[A-Za-z0-9-]+$"))
  ' "$create_resp")" || die "core-lifecycle: CreateVolume response missing valid id"
  CORE_LIFECYCLE_VOLUME_ID="$vol_id"

  CORE_LIFECYCLE_VOL_ENV_A_NAME="core-vol-a-${id}"
  core_lifecycle_create_volume_env "$CORE_LIFECYCLE_VOL_ENV_A_NAME" "$mount_path" CORE_LIFECYCLE_VOL_ENV_A_ID 1 || vol_create_rc=$?
  if [[ "$vol_create_rc" == 2 ]]; then
    log "core-lifecycle: persistent volume attach requires metal-v2 on this runtime; verifying volume available and deleting"
    core_lifecycle_wait_volume_available ||
      die "core-lifecycle: volume $vol_id not available after runtime gate refusal"
  else
    core_lifecycle_wait_env_running "$CORE_LIFECYCLE_VOL_ENV_A_ID" ||
      die "core-lifecycle: volume writer sandbox $CORE_LIFECYCLE_VOL_ENV_A_ID failed to start"
    core_lifecycle_run_in_env "$CORE_LIFECYCLE_VOL_ENV_A_ID" "
set -eu
test -d $(shell_quote "$mount_path")
printf '%s\n' $(shell_quote "$marker_val") > $(shell_quote "$marker_path")
sync
" || die "core-lifecycle: failed to write marker to attached volume in $CORE_LIFECYCLE_VOL_ENV_A_ID"

    core_lifecycle_delete_env_by_id "$CORE_LIFECYCLE_VOL_ENV_A_ID" "volume-writer" ||
      die "core-lifecycle: failed to delete volume writer sandbox $CORE_LIFECYCLE_VOL_ENV_A_ID"
    CORE_LIFECYCLE_VOL_ENV_A_ID=""
    core_lifecycle_wait_volume_available ||
      die "core-lifecycle: volume $vol_id did not return to available after detach"

    CORE_LIFECYCLE_VOL_ENV_B_NAME="core-vol-b-${id}"
    core_lifecycle_create_volume_env "$CORE_LIFECYCLE_VOL_ENV_B_NAME" "$mount_path" CORE_LIFECYCLE_VOL_ENV_B_ID
    core_lifecycle_wait_env_running "$CORE_LIFECYCLE_VOL_ENV_B_ID" ||
      die "core-lifecycle: volume reader sandbox $CORE_LIFECYCLE_VOL_ENV_B_ID failed to start"
    core_lifecycle_run_in_env "$CORE_LIFECYCLE_VOL_ENV_B_ID" "
set -eu
got=\"\$(cat $(shell_quote "$marker_path"))\"
[ \"\$got\" = $(shell_quote "$marker_val") ]
" || die "core-lifecycle: volume marker missing or mismatched after reattach to $CORE_LIFECYCLE_VOL_ENV_B_ID"

    core_lifecycle_delete_env_by_id "$CORE_LIFECYCLE_VOL_ENV_B_ID" "volume-reader" ||
      die "core-lifecycle: failed to delete volume reader sandbox $CORE_LIFECYCLE_VOL_ENV_B_ID"
    CORE_LIFECYCLE_VOL_ENV_B_ID=""
    core_lifecycle_wait_volume_available ||
      die "core-lifecycle: volume $vol_id did not return to available before DeleteVolume"
  fi

  jq -n --arg org "$CORE_LIFECYCLE_ORG_ID" --arg vol "$vol_id" \
    '{orgId: $org, volumeId: $vol}' >"$del_req"
  core_lifecycle_connect_rpc codewire.v1.VolumeService DeleteVolume "$del_req" "$del_resp" ||
    die "core-lifecycle: DeleteVolume failed for $vol_id"
  CORE_LIFECYCLE_VOLUME_ID=""
  if [[ "$vol_create_rc" == 2 ]]; then
    log "core-lifecycle: persistent volume create/get/runtime-gate/delete passed"
  else
    log "core-lifecycle: persistent volume create/attach/detach/reattach/delete passed"
  fi
}

# 4. FileService upload + StatFile + ListFiles + download roundtrip
run_core_lifecycle_file_service() {
  local id="$1" source="$ENV_ID"
  local remote_name=".cw-core-lifecycle-file-${id}.txt"
  local remote_path="/workspace/${remote_name}"
  local local_src="$TMPDIR_SMOKE/core-lifecycle-upload.txt"
  local local_dst="$TMPDIR_SMOKE/core-lifecycle-download.txt"
  local stat_req="$TMPDIR_SMOKE/core-lifecycle-stat.req.json"
  local stat_resp="$TMPDIR_SMOKE/core-lifecycle-stat.resp.json"
  local list_req="$TMPDIR_SMOKE/core-lifecycle-list.req.json"
  local list_resp="$TMPDIR_SMOKE/core-lifecycle-list.resp.json"
  local expected_size

  log "core-lifecycle: exercising FileService upload, StatFile, ListFiles, download"
  printf 'core-lifecycle-file-payload-%s\n' "$id" >"$local_src"
  expected_size="$(wc -c <"$local_src" | tr -d '[:space:]')"

  cw_with_timeout 60 --cloud cp "$local_src" "${source}:${remote_path}" >/dev/null ||
    die "core-lifecycle: FileService upload via cw cp failed"

  jq -n --arg org "$CORE_LIFECYCLE_ORG_ID" --arg env "$source" --arg path "$remote_path" \
    '{orgId: $org, environmentId: $env, path: $path}' >"$stat_req"
  core_lifecycle_connect_rpc codewire.v1.FileService StatFile "$stat_req" "$stat_resp" ||
    die "core-lifecycle: FileService.StatFile failed"
  jq -e --arg name "$remote_name" --argjson size "$expected_size" '
    .entry.name == $name
    and ((.entry.size | tonumber) == $size)
    and ((.entry.isDir // false) == false)
  ' "$stat_resp" >/dev/null || die "core-lifecycle: FileService.StatFile returned unexpected metadata"

  jq -n --arg org "$CORE_LIFECYCLE_ORG_ID" --arg env "$source" --arg path "/workspace" \
    '{orgId: $org, environmentId: $env, path: $path}' >"$list_req"
  core_lifecycle_connect_rpc codewire.v1.FileService ListFiles "$list_req" "$list_resp" ||
    die "core-lifecycle: FileService.ListFiles failed"
  jq -e --arg name "$remote_name" '
    (.entries // []) | any(.[]; .name == $name)
  ' "$list_resp" >/dev/null || die "core-lifecycle: FileService.ListFiles missing uploaded file $remote_name"

  rm -f -- "$local_dst"
  cw_with_timeout 60 --cloud cp "${source}:${remote_path}" "$local_dst" >/dev/null ||
    die "core-lifecycle: FileService download via cw cp failed"
  cmp -s "$local_src" "$local_dst" ||
    die "core-lifecycle: FileService downloaded content does not match uploaded payload"
  log "core-lifecycle: FileService upload/stat/list/download roundtrip passed"
}

# 5. Custom OCI image boot (default ubuntu:24.04)
run_core_lifecycle_custom_oci_boot() {
  local id="$1"
  local oci_image="${SMOKE_CORE_LIFECYCLE_OCI_IMAGE:-ubuntu:24.04}"
  local create_out="$TMPDIR_SMOKE/core-lifecycle-oci-create.json"
  local oci_id

  log "core-lifecycle: exercising custom OCI image boot (${oci_image})"
  CORE_LIFECYCLE_OCI_NAME="core-oci-${id}"
  cw_with_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud create \
    --name "$CORE_LIFECYCLE_OCI_NAME" \
    --image "$oci_image" \
    --no-file --no-profile --no-network \
    --ttl "$SMOKE_TTL" --yes --output json >"$create_out" ||
    die "core-lifecycle: custom OCI create failed for ${oci_image}"
  oci_id="$(jq -er --arg name "$CORE_LIFECYCLE_OCI_NAME" '
    select(.name == $name) | .id | select(type == "string" and test("^[A-Za-z0-9-]+$"))
  ' "$create_out")" || die "core-lifecycle: custom OCI create receipt invalid"
  CORE_LIFECYCLE_OCI_ENV_ID="$oci_id"

  core_lifecycle_wait_env_running "$oci_id" ||
    die "core-lifecycle: custom OCI sandbox $oci_id failed to reach running exec state"
  # shellcheck disable=SC2016 # The remote guest shell expands $(uname -s).
  core_lifecycle_run_in_env "$oci_id" '
set -eu
[ "$(uname -s)" = "Linux" ]
test -r /etc/os-release
printf "custom-oci-ok\n"
' || die "core-lifecycle: custom OCI sandbox $oci_id failed command execution"

  core_lifecycle_delete_env_by_id "$oci_id" "custom-oci" ||
    die "core-lifecycle: failed to delete custom OCI sandbox $oci_id"
  CORE_LIFECYCLE_OCI_ENV_ID=""
  log "core-lifecycle: custom OCI image boot (${oci_image}) passed"
}

cleanup_core_lifecycle_journey() {
  if [[ -n "$CORE_LIFECYCLE_SOURCE_ENV_ID" ]]; then
    ENV_ID="$CORE_LIFECYCLE_SOURCE_ENV_ID"
  fi
  [[ "$CORE_LIFECYCLE_ACTIVE" == 1 ]] || return 0
  local rc=0 del_req del_resp

  if [[ -n "$CORE_LIFECYCLE_FORK_ID" ]]; then
    core_lifecycle_delete_env_by_id "$CORE_LIFECYCLE_FORK_ID" "fork" || rc=1
    CORE_LIFECYCLE_FORK_ID=""
  fi
  if [[ -n "$CORE_LIFECYCLE_OCI_ENV_ID" ]]; then
    core_lifecycle_delete_env_by_id "$CORE_LIFECYCLE_OCI_ENV_ID" "custom-oci" || rc=1
    CORE_LIFECYCLE_OCI_ENV_ID=""
  fi
  if [[ -n "$CORE_LIFECYCLE_VOL_ENV_B_ID" ]]; then
    core_lifecycle_delete_env_by_id "$CORE_LIFECYCLE_VOL_ENV_B_ID" "volume-reader" || rc=1
    CORE_LIFECYCLE_VOL_ENV_B_ID=""
  fi
  if [[ -n "$CORE_LIFECYCLE_VOL_ENV_A_ID" ]]; then
    core_lifecycle_delete_env_by_id "$CORE_LIFECYCLE_VOL_ENV_A_ID" "volume-writer" || rc=1
    CORE_LIFECYCLE_VOL_ENV_A_ID=""
  fi
  if [[ -n "$CORE_LIFECYCLE_VOLUME_ID" && -n "$CORE_LIFECYCLE_ORG_ID" ]]; then
    core_lifecycle_wait_volume_available || true
    del_req="$TMPDIR_SMOKE/core-lifecycle-vol-cleanup.req.json"
    del_resp="$TMPDIR_SMOKE/core-lifecycle-vol-cleanup.resp.json"
    jq -n --arg org "$CORE_LIFECYCLE_ORG_ID" --arg vol "$CORE_LIFECYCLE_VOLUME_ID" \
      '{orgId: $org, volumeId: $vol}' >"$del_req"
    if ! core_lifecycle_connect_rpc codewire.v1.VolumeService DeleteVolume "$del_req" "$del_resp"; then
      log "core-lifecycle: cleanup DeleteVolume failed for $CORE_LIFECYCLE_VOLUME_ID"
      rc=1
    fi
    CORE_LIFECYCLE_VOLUME_ID=""
  fi
  if [[ -n "$CORE_LIFECYCLE_CHECKPOINT_ID" && -n "$ENV_ID" ]]; then
    if ! cw_with_timeout 60 --cloud checkpoint rm "$CORE_LIFECYCLE_CHECKPOINT_ID" --env "$ENV_ID" >/dev/null 2>&1; then
      log "core-lifecycle: cleanup DeleteCheckpoint failed for $CORE_LIFECYCLE_CHECKPOINT_ID"
      rc=1
    fi
    CORE_LIFECYCLE_CHECKPOINT_ID=""
  fi
  if [[ -n "$CORE_LIFECYCLE_SNAPSHOT_ID" ]]; then
    if ! cw_with_timeout 60 --cloud snapshot rm "$CORE_LIFECYCLE_SNAPSHOT_ID" >/dev/null 2>&1; then
      log "core-lifecycle: cleanup DeleteSnapshot failed for $CORE_LIFECYCLE_SNAPSHOT_ID"
      rc=1
    fi
    CORE_LIFECYCLE_SNAPSHOT_ID=""
  fi
  CORE_LIFECYCLE_SOURCE_ENV_ID=""
  CORE_LIFECYCLE_ACTIVE=0
  return "$rc"
}

run_core_lifecycle_smoke() {
  local id="${ENV_ID//-/}" info_out="$TMPDIR_SMOKE/core-lifecycle-source-info.json"
  id="${id:0:16}"

  [[ -z "$SMOKE_EXISTING_ENV_ID" ]] ||
    die 'core-lifecycle journey requires a fresh disposable environment; --existing-env is unsupported'
  require_cmd curl
  require_cmd jq

  CORE_LIFECYCLE_SOURCE_ENV_ID="$ENV_ID"
  CORE_LIFECYCLE_ACTIVE=1
  cw_with_timeout 30 --cloud info "$ENV_ID" --output json >"$info_out" ||
    die "core-lifecycle: failed to inspect source environment $ENV_ID"
  CORE_LIFECYCLE_ORG_ID="$(jq -er --arg id "$ENV_ID" '
    select(.id == $id) | .org_id | select(type == "string" and length > 0)
  ' "$info_out")" || die "core-lifecycle: source environment info missing org_id"

  local base_tmpdir="$TMPDIR_SMOKE"
  local primary_tmpdir="$base_tmpdir/core-lifecycle-primary"
  local vol_tmpdir="$base_tmpdir/core-lifecycle-volume"
  local oci_tmpdir="$base_tmpdir/core-lifecycle-oci"
  mkdir -p "$primary_tmpdir" "$vol_tmpdir" "$oci_tmpdir"

  local primary_pid vol_pid oci_pid primary_rc=0 vol_rc=0 oci_rc=0
  (
    TMPDIR_SMOKE="$vol_tmpdir"
    trap 'cleanup_core_lifecycle_journey || true' EXIT
    run_core_lifecycle_volume "$id"
  ) &
  vol_pid=$!
  (
    TMPDIR_SMOKE="$oci_tmpdir"
    trap 'cleanup_core_lifecycle_journey || true' EXIT
    run_core_lifecycle_custom_oci_boot "$id"
  ) &
  oci_pid=$!
  (
    TMPDIR_SMOKE="$primary_tmpdir"
    trap 'cleanup_core_lifecycle_journey || true' EXIT
    run_core_lifecycle_snapshot_fork "$id"
    run_core_lifecycle_pause_and_checkpoint "$id"
    run_core_lifecycle_file_service "$id"
  ) &
  primary_pid=$!

  wait "$primary_pid" || primary_rc=$?
  wait "$vol_pid" || vol_rc=$?
  wait "$oci_pid" || oci_rc=$?
  ENV_ID="$CORE_LIFECYCLE_SOURCE_ENV_ID"
  CORE_LIFECYCLE_SOURCE_ENV_ID=""
  CORE_LIFECYCLE_ACTIVE=0
  if (( primary_rc != 0 || vol_rc != 0 || oci_rc != 0 )); then
    die "core-lifecycle: one or more lifecycle journeys failed (primary=${primary_rc}, volume=${vol_rc}, custom_oci=${oci_rc})"
  fi
  log "core-lifecycle: all Tier 1 customer lifecycle checks passed"
}
