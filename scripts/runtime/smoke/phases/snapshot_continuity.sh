#!/usr/bin/env bash
# Snapshot continuity phase:
#   1. Full-rootfs marker set across /workspace, /home/codewire, /etc, /opt,
#      /root, /newdir, /usr/local/bin.
#   2. Same-release snapshot create + restore + full-rootfs marker verification.
#   3. Cross-image-digest snapshot restore (#9028): create on workspace image A
#      (N-1 digest), write full-rootfs markers, snapshot, restore without
#      --image (server pins snapshot image), assert all 7 markers survive, and
#      assert explicit mismatched --image B fails fast rather than booting empty.
#   4. Standing N-1 canary snapshot: if present, verify restore preserves
#      markers; if missing or --refresh-canary is set, create/refresh it.

smoke_snapshot_find_by_name() {
  local name="$1"
  local ls_out="$SMOKE_PHASE_TMP/snap-ls-${name}.json"
  smoke_cw_timeout 60 --cloud snapshot ls --output json >"$ls_out" || return 1
  jq -r --arg name "$name" '
    if type == "array" then
      (.[] | select(.name == $name) | .id // empty)
    else
      empty
    end
  ' "$ls_out" | head -n 1
}

smoke_phase_snapshot_continuity() {
  local run_id="$SMOKE_RUN_ID"
  local image_a="$SMOKE_IMAGE_A"
  local image_b="$SMOKE_IMAGE_B"
  local src_id="" same_snap_id="" same_restore_id=""
  local cross_src_id="" cross_snap_id="" cross_restore_id=""
  local snap_out snap_ls mismatch_out mismatch_err mismatch_rc=0
  local same_token="same-release-${run_id}"
  local cross_token="cross-image-${run_id}"

  smoke_verify_whoami

  if [[ -z "$image_b" ]]; then
    image_b="$(smoke_workspace_current_image)"
  fi
  if [[ -z "$image_a" ]]; then
    image_a="$(smoke_workspace_previous_image)"
  fi

  # --- 1 & 2. Same-release snapshot with full-rootfs markers ---
  smoke_log "snapshot-continuity: creating same-release source sandbox (${image_b})"
  smoke_create_env "${SMOKE_NAME_PREFIX}-snap-src-${run_id}" src_id --image "$image_b"
  smoke_wait_env_running "$src_id"
  smoke_write_full_rootfs_markers "$src_id" "$same_token"
  smoke_verify_full_rootfs_markers "$src_id" "$same_token" "same-release-source"

  snap_out="$SMOKE_PHASE_TMP/snap-same-create.json"
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud snapshot create "$src_id" \
    --name "${SMOKE_NAME_PREFIX}-snap-same-${run_id}" --output json >"$snap_out" ||
    smoke_die "snapshot-continuity: same-release CreateSnapshot failed"
  same_snap_id="$(jq -er '.id | select(type == "string" and test("^[A-Za-z0-9-]+$"))' "$snap_out")" ||
    smoke_die "snapshot-continuity: same-release CreateSnapshot returned invalid id"
  smoke_track_snapshot "$same_snap_id"

  snap_ls="$SMOKE_PHASE_TMP/snap-same-ls.json"
  smoke_cw_timeout 60 --cloud snapshot ls --output json >"$snap_ls" ||
    smoke_die "snapshot-continuity: ListSnapshots failed"
  jq -e --arg id "$same_snap_id" 'type == "array" and any(.[]; .id == $id)' "$snap_ls" >/dev/null ||
    smoke_die "snapshot-continuity: ListSnapshots missing $same_snap_id"

  smoke_log "snapshot-continuity: restoring same-release snapshot ${same_snap_id} without --image"
  smoke_create_env "${SMOKE_NAME_PREFIX}-snap-same-rest-${run_id}" same_restore_id \
    --snapshot "$same_snap_id"
  smoke_wait_env_running "$same_restore_id"
  smoke_verify_full_rootfs_markers "$same_restore_id" "$same_token" "same-release-restore"

  # --- 3. Cross-image-digest snapshot restore (#9028) ---
  smoke_log "snapshot-continuity: creating image-A source sandbox (${image_a})"
  smoke_create_env "${SMOKE_NAME_PREFIX}-snap-imga-${run_id}" cross_src_id --image "$image_a"
  smoke_wait_env_running "$cross_src_id"
  smoke_write_full_rootfs_markers "$cross_src_id" "$cross_token"
  smoke_verify_full_rootfs_markers "$cross_src_id" "$cross_token" "cross-image-source"

  snap_out="$SMOKE_PHASE_TMP/snap-cross-create.json"
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud snapshot create "$cross_src_id" \
    --name "${SMOKE_NAME_PREFIX}-snap-cross-${run_id}" --output json >"$snap_out" ||
    smoke_die "snapshot-continuity: cross-image CreateSnapshot failed"
  cross_snap_id="$(jq -er '.id | select(type == "string" and test("^[A-Za-z0-9-]+$"))' "$snap_out")" ||
    smoke_die "snapshot-continuity: cross-image CreateSnapshot returned invalid id"
  smoke_track_snapshot "$cross_snap_id"

  smoke_log "snapshot-continuity: restoring cross-image snapshot ${cross_snap_id} without --image (server resolves image A)"
  smoke_create_env "${SMOKE_NAME_PREFIX}-snap-cross-rest-${run_id}" cross_restore_id \
    --snapshot "$cross_snap_id"
  smoke_wait_env_running "$cross_restore_id"
  smoke_verify_full_rootfs_markers "$cross_restore_id" "$cross_token" "cross-image-restore"

  # Explicit mismatched --image B on snapshot from image A must fail fast.
  if [[ "$image_a" != "$image_b" ]]; then
    smoke_log "snapshot-continuity: verifying explicit mismatched --image fails fast"
    mismatch_out="$SMOKE_PHASE_TMP/snap-mismatch.out"
    mismatch_err="$SMOKE_PHASE_TMP/snap-mismatch.err"
    : >"$mismatch_out"
    : >"$mismatch_err"
    mismatch_rc=0
    local -a mismatch_args=(
      --cloud create
      --no-file --no-profile --no-network
      --name "${SMOKE_NAME_PREFIX}-snap-mismatch-${run_id}"
      --snapshot "$cross_snap_id"
      --image "$image_b"
      --ttl "$SMOKE_TTL"
      --yes --output json
    )
    [[ -z "${SMOKE_ACTIVE_REGION:-}" ]] || mismatch_args+=(--region "$SMOKE_ACTIVE_REGION")
    smoke_cw_timeout 60 "${mismatch_args[@]}" >"$mismatch_out" 2>"$mismatch_err" || mismatch_rc=$?

    if [[ "$mismatch_rc" == 0 ]]; then
      local bad_id
      bad_id="$(jq -r '.id // empty' "$mismatch_out" 2>/dev/null || true)"
      [[ -z "$bad_id" ]] || smoke_track_env "$bad_id"
      smoke_die "snapshot-continuity: explicit mismatched --image unexpectedly succeeded (created ${bad_id:-unknown})"
    fi
    if smoke_has_fatal_error_signal "$mismatch_err" "$mismatch_out"; then
      cat "$mismatch_err" >&2 || true
      smoke_die "snapshot-continuity: explicit mismatched --image failed with fatal 5xx/timeout instead of actionable error"
    fi
    smoke_log "snapshot-continuity: explicit mismatched --image rejected cleanly"
  fi

  # --- 4. Standing N-1 canary snapshot (both Dev and Prod smoke identity) ---
  local canary_name="${SMOKE_CANARY_SNAPSHOT_NAME:-smoke-canary-${SMOKE_ENV}-${SMOKE_ACTIVE_RUNTIME}}"
  local canary_token="standing-canary-${SMOKE_ENV}-${SMOKE_ACTIVE_RUNTIME}"
  local canary_id="" canary_restore_id="" canary_src_id=""

  canary_id="$(smoke_snapshot_find_by_name "$canary_name" || true)"
  if [[ -n "$canary_id" ]]; then
    smoke_log "snapshot-continuity: verifying standing canary snapshot ${canary_name} (${canary_id})"
    smoke_create_env "${SMOKE_NAME_PREFIX}-canary-rest-${run_id}" canary_restore_id \
      --snapshot "$canary_id"
    smoke_wait_env_running "$canary_restore_id"
    smoke_verify_full_rootfs_markers "$canary_restore_id" "$canary_token" "standing-canary-restore"
    smoke_log "snapshot-continuity: standing canary snapshot ${canary_name} verified"
  else
    smoke_log "snapshot-continuity: standing canary snapshot ${canary_name} not found yet"
  fi

  if [[ "${SMOKE_REFRESH_CANARY:-0}" == "1" ]]; then
    smoke_log "snapshot-continuity: refreshing standing canary snapshot ${canary_name}"
    if [[ -n "$canary_id" ]]; then
      smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud snapshot rm "$canary_id" >/dev/null ||
        smoke_die "snapshot-continuity: failed to remove previous canary snapshot $canary_id"
    fi
    smoke_create_env "${SMOKE_NAME_PREFIX}-canary-src-${run_id}" canary_src_id --image "$image_b"
    smoke_wait_env_running "$canary_src_id"
    smoke_write_full_rootfs_markers "$canary_src_id" "$canary_token"
    snap_out="$SMOKE_PHASE_TMP/snap-canary-create.json"
    smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud snapshot create "$canary_src_id" \
      --name "$canary_name" --output json >"$snap_out" ||
      smoke_die "snapshot-continuity: failed to create standing canary snapshot $canary_name"
    # Intentionally NOT tracked in SMOKE_CREATED_SNAPSHOTS so it persists across releases.
    smoke_log "snapshot-continuity: standing canary snapshot ${canary_name} refreshed"
  fi

  smoke_log "snapshot-continuity: passed"
}
