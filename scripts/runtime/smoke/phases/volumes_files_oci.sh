#!/usr/bin/env bash
# Volumes, FileService (cw cp), and custom OCI boot phases.

smoke_volume_is_available() {
  local vol_id="$1"
  local req="$SMOKE_PHASE_TMP/vol-get.req.json"
  local resp="$SMOKE_PHASE_TMP/vol-get.resp.json"
  jq -n --arg org "$SMOKE_PHASE_ORG_ID" --arg vol "$vol_id" \
    '{orgId: $org, volumeId: $vol}' >"$req"
  smoke_connect_rpc codewire.v1.VolumeService GetVolume "$req" "$resp" || return 1
  jq -e '.volume.state == "VOLUME_STATE_AVAILABLE"' "$resp" >/dev/null 2>&1
}

smoke_create_volume_env() {
  local name="$1" vol_id="$2" mount_path="$3" out_var="$4" allow_gate="${5:-0}"
  local req="$SMOKE_PHASE_TMP/vol-env-${name}.req.json"
  local resp="$SMOKE_PHASE_TMP/vol-env-${name}.resp.json"
  local tier_enum resolved_image created_id rpc_rc=0 rpc_status="" rpc_body=""

  tier_enum="$(smoke_isolation_tier_enum "${SMOKE_ISOLATION_TIER:-standard}")"
  resolved_image="${SMOKE_IMAGE_B:-$(smoke_workspace_current_image)}"
  jq -n \
    --arg org "$SMOKE_PHASE_ORG_ID" \
    --arg name "$name" \
    --arg image "$resolved_image" \
    --arg tier "$tier_enum" \
    --arg vol "$vol_id" \
    --arg mount "$mount_path" \
    --argjson cpu "${SMOKE_CPU:-2000}" \
    --argjson mem "${SMOKE_MEMORY:-4096}" \
    --argjson disk "${SMOKE_DISK:-10}" \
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
    }' >"$req"
  : >"$resp"
  smoke_connect_rpc codewire.v1.EnvironmentService CreateEnvironment "$req" "$resp" || rpc_rc=$?
  if [[ "$rpc_rc" != 0 ]]; then
    rpc_status="${SMOKE_LAST_RPC_HTTP_STATUS:-}"
    if [[ "$allow_gate" == 1 ]] && smoke_is_volumes_require_metal_v2 "$resp" "$rpc_status"; then
      return 2
    fi
    if [[ -s "$resp" ]]; then
      rpc_body="$(tr '\r\n' ' ' <"$resp" | cut -c1-300)"
    fi
    smoke_die "volumes: CreateEnvironment with volume $vol_id failed for $name (http=${rpc_status:-unknown}, body=${rpc_body:-empty})"
  fi
  created_id="$(jq -er --arg name "$name" '
    (.environment // .) | select(.name == $name) | .id
    | select(type == "string" and test("^[A-Za-z0-9-]+$"))
  ' "$resp")" || smoke_die "volumes: CreateEnvironment response missing valid id for $name"
  smoke_track_env "$created_id"
  printf -v "$out_var" '%s' "$created_id"
}

smoke_phase_volumes() {
  local run_id="$SMOKE_RUN_ID"
  local mount_path="${SMOKE_VOLUME_MOUNT_PATH:-/mnt/smoke-vol}"
  local size_gib="${SMOKE_VOLUME_SIZE_GIB:-1}"
  local marker_path="${mount_path}/.cw-smoke-vol-marker"
  local marker_val="vol-marker-${run_id}"
  local probe_id="" vol_id="" env_a="" env_b=""
  local create_req="$SMOKE_PHASE_TMP/vol-create.req.json"
  local create_resp="$SMOKE_PHASE_TMP/vol-create.resp.json"
  local allow_gate=0 vol_rc=0

  smoke_require_cmd curl
  smoke_require_cmd jq
  smoke_verify_whoami

  # Standard runtime may gate persistent volumes to metal-v2; metal-v2 must pass full attach.
  if [[ "$SMOKE_ACTIVE_RUNTIME" == "standard" ]]; then
    allow_gate=1
  fi

  # Discover org_id via a lightweight probe sandbox if SMOKE_ORG_ID is unset.
  if [[ -n "${SMOKE_ORG_ID:-}" ]]; then
    SMOKE_PHASE_ORG_ID="$SMOKE_ORG_ID"
  else
    smoke_create_env "${SMOKE_NAME_PREFIX}-vol-org-${run_id}" probe_id
    SMOKE_PHASE_ORG_ID="$(smoke_env_org_id "$probe_id")"
    smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud rm "$probe_id" --yes >/dev/null 2>&1 || true
  fi

  jq -n --arg org "$SMOKE_PHASE_ORG_ID" --arg name "${SMOKE_NAME_PREFIX}-vol-${run_id}" --argjson size "$size_gib" \
    '{orgId: $org, name: $name, sizeGib: $size}' >"$create_req"
  smoke_connect_rpc codewire.v1.VolumeService CreateVolume "$create_req" "$create_resp" ||
    smoke_die "volumes: CreateVolume failed"
  vol_id="$(jq -er '.volume.id | select(type == "string" and test("^[A-Za-z0-9-]+$"))' "$create_resp")" ||
    smoke_die "volumes: CreateVolume response missing valid id"
  smoke_track_volume "$vol_id"

  smoke_create_volume_env "${SMOKE_NAME_PREFIX}-vol-a-${run_id}" "$vol_id" "$mount_path" env_a "$allow_gate" || vol_rc=$?
  if [[ "$vol_rc" == 2 ]]; then
    smoke_log "volumes: persistent volumes gated to metal-v2 on standard runtime; verifying volume stays available"
    smoke_wait_until "volume $vol_id available" "$(($(smoke_seconds_now) + SMOKE_TIMEOUT_SECONDS))" \
      smoke_volume_is_available "$vol_id" ||
      smoke_die "volumes: volume $vol_id not available after runtime gate refusal"
    smoke_log "volumes: standard runtime gate verified"
    return 0
  fi

  smoke_wait_env_running "$env_a"
  smoke_exec_in_env "$env_a" "set -eu; test -d $(smoke_shell_quote "$mount_path"); printf '%s\n' $(smoke_shell_quote "$marker_val") > $(smoke_shell_quote "$marker_path"); sync" >/dev/null ||
    smoke_die "volumes: failed to write marker to volume in $env_a"

  smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud rm "$env_a" --yes >/dev/null ||
    smoke_die "volumes: failed to delete writer sandbox $env_a"
  smoke_wait_until "volume $vol_id available after detach" "$(($(smoke_seconds_now) + SMOKE_TIMEOUT_SECONDS))" \
    smoke_volume_is_available "$vol_id" ||
    smoke_die "volumes: volume $vol_id did not return to available after detach"

  smoke_create_volume_env "${SMOKE_NAME_PREFIX}-vol-b-${run_id}" "$vol_id" "$mount_path" env_b 0
  smoke_wait_env_running "$env_b"
  smoke_exec_in_env "$env_b" "set -eu; got=\"\$(cat $(smoke_shell_quote "$marker_path"))\"; [ \"\$got\" = $(smoke_shell_quote "$marker_val") ]" >/dev/null ||
    smoke_die "volumes: marker missing or mismatched after reattach to $env_b"

  smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud rm "$env_b" --yes >/dev/null ||
    smoke_die "volumes: failed to delete reader sandbox $env_b"
  smoke_wait_until "volume $vol_id available before delete" "$(($(smoke_seconds_now) + SMOKE_TIMEOUT_SECONDS))" \
    smoke_volume_is_available "$vol_id" ||
    smoke_die "volumes: volume $vol_id did not return to available before delete"
  smoke_log "volumes: create/attach/detach/reattach/delete passed"
}

smoke_phase_files() {
  local run_id="$SMOKE_RUN_ID"
  local env_id="" org_id=""
  local remote_name=".cw-smoke-file-${run_id}.txt"
  local remote_path="/workspace/${remote_name}"
  local local_src="$SMOKE_PHASE_TMP/file-upload.txt"
  local local_dst="$SMOKE_PHASE_TMP/file-download.txt"
  local stat_req="$SMOKE_PHASE_TMP/stat.req.json"
  local stat_resp="$SMOKE_PHASE_TMP/stat.resp.json"
  local list_req="$SMOKE_PHASE_TMP/list.req.json"
  local list_resp="$SMOKE_PHASE_TMP/list.resp.json"
  local expected_size

  smoke_require_cmd curl
  smoke_require_cmd jq
  smoke_verify_whoami

  smoke_create_env "${SMOKE_NAME_PREFIX}-files-${run_id}" env_id
  smoke_wait_env_running "$env_id"
  org_id="${SMOKE_ORG_ID:-$(smoke_env_org_id "$env_id")}"

  printf 'unified-smoke-file-payload-%s\n' "$run_id" >"$local_src"
  expected_size="$(wc -c <"$local_src" | tr -d '[:space:]')"

  smoke_cw_timeout 60 --cloud cp "$local_src" "${env_id}:${remote_path}" >/dev/null ||
    smoke_die "files: cw cp upload failed"

  jq -n --arg org "$org_id" --arg env "$env_id" --arg path "$remote_path" \
    '{orgId: $org, environmentId: $env, path: $path}' >"$stat_req"
  smoke_connect_rpc codewire.v1.FileService StatFile "$stat_req" "$stat_resp" ||
    smoke_die "files: FileService.StatFile failed"
  jq -e --arg name "$remote_name" --argjson size "$expected_size" '
    .entry.name == $name
    and ((.entry.size | tonumber) == $size)
    and ((.entry.isDir // false) == false)
  ' "$stat_resp" >/dev/null || smoke_die "files: FileService.StatFile returned unexpected metadata"

  jq -n --arg org "$org_id" --arg env "$env_id" --arg path "/workspace" \
    '{orgId: $org, environmentId: $env, path: $path}' >"$list_req"
  smoke_connect_rpc codewire.v1.FileService ListFiles "$list_req" "$list_resp" ||
    smoke_die "files: FileService.ListFiles failed"
  jq -e --arg name "$remote_name" '(.entries // []) | any(.[]; .name == $name)' "$list_resp" >/dev/null ||
    smoke_die "files: FileService.ListFiles missing $remote_name"

  rm -f -- "$local_dst"
  smoke_cw_timeout 60 --cloud cp "${env_id}:${remote_path}" "$local_dst" >/dev/null ||
    smoke_die "files: cw cp download failed"
  cmp -s "$local_src" "$local_dst" ||
    smoke_die "files: downloaded file bytes do not match uploaded payload"
  smoke_log "files: cw cp upload/StatFile/ListFiles/download passed"
}

smoke_phase_custom_oci() {
  local run_id="$SMOKE_RUN_ID"
  local oci_image="${SMOKE_OCI_IMAGE:-ubuntu:24.04}"
  local oci_id=""

  smoke_verify_whoami
  smoke_log "custom-oci: booting ${oci_image}"
  smoke_create_env "${SMOKE_NAME_PREFIX}-oci-${run_id}" oci_id --image "$oci_image"
  smoke_wait_env_running "$oci_id"
  # shellcheck disable=SC2016 # Remote guest shell expands $(uname -s).
  smoke_exec_in_env "$oci_id" 'set -eu; [ "$(uname -s)" = "Linux" ]; test -r /etc/os-release; printf "custom-oci-ok\n"' >/dev/null ||
    smoke_die "custom-oci: command execution failed in $oci_id"
  smoke_log "custom-oci: boot and exec passed for ${oci_image}"
}
