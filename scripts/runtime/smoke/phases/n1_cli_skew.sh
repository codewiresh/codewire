#!/usr/bin/env bash
# N-1 CLI vs N server version skew phase:
#   Runs the previous released `cw` binary (--n1-cw-bin / SMOKE_N1_CW_BIN)
#   against the target server for:
#     whoami -> create (without --image, verifying server-side resolution) ->
#     full-rootfs markers -> snapshot create -> create --snapshot (without --image) ->
#     stop/start -> fork (with clean live_fork_unavailable fallback) -> cleanup.

smoke_phase_n1_cli_skew() {
  local run_id="$SMOKE_RUN_ID"
  local n1_bin="${SMOKE_N1_CW_BIN:-}"
  local saved_bin="$SMOKE_ACTIVE_CW_BIN"
  local src_id="" snap_id="" rest_id="" fork_id=""
  local marker="n1-cli-skew-${run_id}"
  local snap_out="$SMOKE_PHASE_TMP/n1-snap.json"
  local fork_out="$SMOKE_PHASE_TMP/n1-fork.json"
  local fork_err="$SMOKE_PHASE_TMP/n1-fork.err"
  local fork_rc=0

  if [[ -z "$n1_bin" ]]; then
    if [[ "${SMOKE_PHASE_EXPLICIT:-0}" == "1" ]]; then
      smoke_die "n1-cli-skew: --n1-cw-bin PATH (or SMOKE_N1_CW_BIN) is required when n1-cli-skew is explicitly selected"
    fi
    smoke_log "n1-cli-skew: skipped (no --n1-cw-bin configured)"
    # shellcheck disable=SC2034 # Read by scripts/runtime/smoke.sh runner.
    SMOKE_PHASE_STATUS="skipped"
    return 0
  fi

  [[ -x "$n1_bin" ]] || smoke_die "n1-cli-skew: --n1-cw-bin '$n1_bin' is not executable"
  SMOKE_ACTIVE_CW_BIN="$n1_bin"

  smoke_log "n1-cli-skew: running against ${SMOKE_ACTIVE_SERVER_URL} with N-1 CLI (${n1_bin})"
  smoke_verify_whoami

  # 1. Create without --image (tests server-side default resolution with N-1 CLI)
  smoke_create_env "${SMOKE_NAME_PREFIX}-n1-src-${run_id}" src_id
  smoke_wait_env_running "$src_id"
  smoke_write_full_rootfs_markers "$src_id" "$marker"

  # 2. Snapshot create + restore without --image via N-1 CLI
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud snapshot create "$src_id" \
    --name "${SMOKE_NAME_PREFIX}-n1-snap-${run_id}" --output json >"$snap_out" ||
    smoke_die "n1-cli-skew: snapshot create failed"
  snap_id="$(jq -er '.id | select(type == "string" and test("^[A-Za-z0-9-]+$"))' "$snap_out")" ||
    smoke_die "n1-cli-skew: snapshot create returned invalid id"
  smoke_track_snapshot "$snap_id"

  smoke_create_env "${SMOKE_NAME_PREFIX}-n1-rest-${run_id}" rest_id --snapshot "$snap_id"
  smoke_wait_env_running "$rest_id"
  smoke_verify_full_rootfs_markers "$rest_id" "$marker" "n1-cli-snapshot-restore"

  # 3. Stop / Start via N-1 CLI
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud stop "$src_id" >/dev/null ||
    smoke_die "n1-cli-skew: stop failed"
  smoke_wait_env_state "$src_id" stopped
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud start "$src_id" >/dev/null ||
    smoke_die "n1-cli-skew: start failed"
  smoke_wait_env_state "$src_id" running
  smoke_verify_full_rootfs_markers "$src_id" "$marker" "n1-cli-stop-start"

  # 4. Fork via N-1 CLI (clean handling if live_fork_unavailable)
  : >"$fork_out"
  : >"$fork_err"
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud fork "$src_id" \
    --name "${SMOKE_NAME_PREFIX}-n1-fork-${run_id}" --no-network --ttl "$SMOKE_TTL" \
    --yes --output json >"$fork_out" 2>"$fork_err" || fork_rc=$?
  if [[ "$fork_rc" == 0 ]]; then
    fork_id="$(jq -er --arg src "$src_id" '.id | select(type == "string" and . != $src)' "$fork_out")" ||
      smoke_die "n1-cli-skew: fork returned invalid id"
    smoke_track_env "$fork_id"
    smoke_wait_env_running "$fork_id"
    smoke_verify_full_rootfs_markers "$fork_id" "$marker" "n1-cli-fork"
  elif ! smoke_is_live_fork_unavailable "$fork_err" "$fork_out"; then
    cat "$fork_err" >&2 || true
    smoke_die "n1-cli-skew: fork failed unexpectedly"
  fi

  SMOKE_ACTIVE_CW_BIN="$saved_bin"
  smoke_log "n1-cli-skew: passed"
}
