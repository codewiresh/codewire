#!/usr/bin/env bash
# Live lifecycle phases:
#   - fork: cw --cloud fork with full-rootfs markers (clean fallback to
#     snapshot clone when live_fork_unavailable; fatal on 5xx/timeout).
#   - checkpoint: cw --cloud checkpoint create/ls/restore/rm with full-rootfs
#     revert verification (clean skip on live_checkpoint_unavailable; fatal on 5xx/timeout).
#   - lifecycle: suspend/resume, stop/start, and hibernate/resume with
#     full-rootfs marker preservation across every transition.

smoke_phase_fork() {
  local run_id="$SMOKE_RUN_ID"
  local src_id="" fork_id="" snap_id=""
  local marker="fork-rootfs-${run_id}"
  local fork_name="${SMOKE_NAME_PREFIX}-fork-${run_id}"
  local fork_out="$SMOKE_PHASE_TMP/fork.json"
  local fork_err="$SMOKE_PHASE_TMP/fork.err"
  local snap_out="$SMOKE_PHASE_TMP/fork-fallback-snap.json"
  local fork_rc=0

  smoke_verify_whoami
  smoke_create_env "${SMOKE_NAME_PREFIX}-fork-src-${run_id}" src_id
  smoke_wait_env_running "$src_id"
  smoke_write_full_rootfs_markers "$src_id" "$marker"

  : >"$fork_out"
  : >"$fork_err"
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud fork "$src_id" \
    --name "$fork_name" --no-network --ttl "$SMOKE_TTL" --yes --output json \
    >"$fork_out" 2>"$fork_err" || fork_rc=$?

  if [[ "$fork_rc" == 0 ]]; then
    fork_id="$(jq -er --arg src "$src_id" '
      .id | select(type == "string" and test("^[A-Za-z0-9-]+$") and . != $src)
    ' "$fork_out")" || smoke_die "fork: invalid ForkEnvironment receipt"
    smoke_track_env "$fork_id"
    smoke_wait_env_running "$fork_id"
    smoke_verify_full_rootfs_markers "$fork_id" "$marker" "live-fork"
    smoke_log "fork: live fork passed (${fork_id})"
  else
    if ! smoke_is_live_fork_unavailable "$fork_err" "$fork_out"; then
      [[ ! -s "$fork_err" ]] || cat "$fork_err" >&2
      smoke_die "fork: ForkEnvironment failed unexpectedly"
    fi
    smoke_log "fork: live fork unavailable on ${SMOKE_ACTIVE_RUNTIME}; verifying source health and snapshot-clone fallback"
    smoke_wait_env_running "$src_id"
    smoke_verify_full_rootfs_markers "$src_id" "$marker" "fork-fallback-source"

    smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud snapshot create "$src_id" \
      --name "${SMOKE_NAME_PREFIX}-fork-snap-${run_id}" --output json >"$snap_out" ||
      smoke_die "fork: fallback CreateSnapshot failed"
    snap_id="$(jq -er '.id | select(type == "string" and test("^[A-Za-z0-9-]+$"))' "$snap_out")" ||
      smoke_die "fork: fallback CreateSnapshot invalid id"
    smoke_track_snapshot "$snap_id"

    smoke_create_env "${fork_name}-clone" fork_id --snapshot "$snap_id"
    smoke_wait_env_running "$fork_id"
    smoke_verify_full_rootfs_markers "$fork_id" "$marker" "fork-snapshot-clone"
    smoke_log "fork: snapshot-clone fallback passed (${fork_id})"
  fi
}

smoke_phase_checkpoint() {
  local run_id="$SMOKE_RUN_ID"
  local src_id="" ckpt_id=""
  local before_token="ckpt-before-${run_id}"
  local after_token="ckpt-after-${run_id}"
  local ckpt_name="${SMOKE_NAME_PREFIX}-ckpt-${run_id}"
  local ckpt_out="$SMOKE_PHASE_TMP/ckpt.json"
  local ckpt_err="$SMOKE_PHASE_TMP/ckpt.err"
  local ckpt_ls="$SMOKE_PHASE_TMP/ckpt-ls.json"
  local ckpt_restore="$SMOKE_PHASE_TMP/ckpt-restore.json"
  local ckpt_rc=0

  smoke_verify_whoami
  smoke_create_env "${SMOKE_NAME_PREFIX}-ckpt-src-${run_id}" src_id
  smoke_wait_env_running "$src_id"
  smoke_write_full_rootfs_markers "$src_id" "$before_token"

  : >"$ckpt_out"
  : >"$ckpt_err"
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud checkpoint create "$src_id" \
    --name "$ckpt_name" --output json >"$ckpt_out" 2>"$ckpt_err" || ckpt_rc=$?

  if [[ "$ckpt_rc" == 0 ]]; then
    ckpt_id="$(jq -er '.id | select(type == "string" and test("^[A-Za-z0-9-]+$"))' "$ckpt_out")" ||
      smoke_die "checkpoint: CreateCheckpoint receipt invalid"
    smoke_track_checkpoint "$src_id" "$ckpt_id"

    smoke_cw_timeout 60 --cloud checkpoint ls --env "$src_id" --output json >"$ckpt_ls" ||
      smoke_die "checkpoint: ListCheckpoints failed"
    jq -e --arg id "$ckpt_id" 'type == "array" and any(.[]; .id == $id)' "$ckpt_ls" >/dev/null ||
      smoke_die "checkpoint: ListCheckpoints missing $ckpt_id"

    smoke_write_full_rootfs_markers "$src_id" "$after_token"
    smoke_verify_full_rootfs_markers "$src_id" "$after_token" "checkpoint-mutated"

    smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud checkpoint restore "$ckpt_id" \
      --env "$src_id" --allow-cold-fallback --yes --output json >"$ckpt_restore" ||
      smoke_die "checkpoint: RestoreCheckpoint failed"
    smoke_wait_env_running "$src_id"
    smoke_verify_full_rootfs_markers "$src_id" "$before_token" "checkpoint-reverted"
    smoke_log "checkpoint: save/mutate/restore full-rootfs revert passed"
  else
    if ! smoke_is_live_checkpoint_unavailable "$ckpt_err" "$ckpt_out"; then
      [[ ! -s "$ckpt_err" ]] || cat "$ckpt_err" >&2
      smoke_die "checkpoint: CreateCheckpoint failed unexpectedly"
    fi
    smoke_log "checkpoint: live checkpoint unavailable on ${SMOKE_ACTIVE_RUNTIME}; verifying source health"
    smoke_wait_env_running "$src_id"
    smoke_verify_full_rootfs_markers "$src_id" "$before_token" "checkpoint-unavailable-source"
  fi
}

smoke_phase_lifecycle() {
  local run_id="$SMOKE_RUN_ID"
  local env_id=""
  local marker="lifecycle-rootfs-${run_id}"
  local hib_out="$SMOKE_PHASE_TMP/hibernate.out"
  local hib_err="$SMOKE_PHASE_TMP/hibernate.err"
  local hib_rc=0

  smoke_verify_whoami
  smoke_create_env "${SMOKE_NAME_PREFIX}-life-${run_id}" env_id
  smoke_wait_env_running "$env_id"
  smoke_write_full_rootfs_markers "$env_id" "$marker"

  # 1. Pause / Resume (suspend -> resume)
  smoke_log "lifecycle: exercising suspend -> resume on ${env_id}"
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud suspend "$env_id" >/dev/null ||
    smoke_die "lifecycle: suspend failed for $env_id"
  smoke_wait_env_state "$env_id" suspended
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud resume "$env_id" >/dev/null ||
    smoke_die "lifecycle: resume failed for $env_id"
  smoke_wait_env_state "$env_id" running
  smoke_verify_full_rootfs_markers "$env_id" "$marker" "after-suspend-resume"

  # 2. Stop / Start (cold boot, verifies no silent overlay/generation reset)
  smoke_log "lifecycle: exercising stop -> start on ${env_id}"
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud stop "$env_id" >/dev/null ||
    smoke_die "lifecycle: stop failed for $env_id"
  smoke_wait_env_state "$env_id" stopped
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud start "$env_id" >/dev/null ||
    smoke_die "lifecycle: start failed for $env_id"
  smoke_wait_env_state "$env_id" running
  smoke_verify_full_rootfs_markers "$env_id" "$marker" "after-stop-start"

  # 3. Hibernate / Resume (or Start)
  smoke_log "lifecycle: exercising hibernate -> start on ${env_id}"
  : >"$hib_out"
  : >"$hib_err"
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud hibernate "$env_id" \
    >"$hib_out" 2>"$hib_err" || hib_rc=$?
  if [[ "$hib_rc" == 0 ]]; then
    smoke_wait_env_state "$env_id" stopped
    smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud start "$env_id" >/dev/null ||
      smoke_die "lifecycle: start after hibernate failed for $env_id"
    smoke_wait_env_state "$env_id" running
    smoke_verify_full_rootfs_markers "$env_id" "$marker" "after-hibernate-start"
    smoke_log "lifecycle: suspend/resume, stop/start, and hibernate/start passed"
  else
    if ! smoke_is_hibernate_unavailable "$hib_err" "$hib_out"; then
      [[ ! -s "$hib_err" ]] || cat "$hib_err" >&2
      smoke_die "lifecycle: hibernate failed unexpectedly for $env_id"
    fi
    smoke_log "lifecycle: hibernate unavailable on ${SMOKE_ACTIVE_RUNTIME}; verifying source health"
    smoke_wait_env_running "$env_id"
    smoke_verify_full_rootfs_markers "$env_id" "$marker" "after-hibernate-unavailable"
  fi
}
