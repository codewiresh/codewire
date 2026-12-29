#!/usr/bin/env bash
# Metal V2 parity phase:
#   1. --no-profile create + immediate cw exec (attempt 1, no retries)
#      + non-empty workspace logs parity gate (cw env daemon logs)
#   1b. direct-UDP tailnet transport gate (`cw doctor tailnet --expect direct_udp`)
#       so Metal V2 cannot silently regress to DERP (unless --skip-metal-v2-direct-udp)
#   2. suspend -> resume + immediate cw exec (attempt 1, no retries)
#   3. Optional --profile create + immediate cw exec (unless --skip-profile)
#   4. Optional golden-restore concurrent burst (--no-profile, default 2 VMs)
#      + immediate cw exec on every VM (unless --skip-golden-restore)

smoke_metal_v2_exec_marker() {
  local check="$1" env_id="$2" expected="$3"
  local out_file="$SMOKE_PHASE_TMP/mv2-exec-${check}-${env_id}.out"
  local err_file="$SMOKE_PHASE_TMP/mv2-exec-${check}-${env_id}.err"
  local rc=0 actual=""

  smoke_cw_timeout "$SMOKE_EXEC_TIMEOUT_SECONDS" --cloud exec --in "$env_id" -- \
    sh -lc "printf '%s\n' $(smoke_shell_quote "$expected")" \
    >"$out_file" 2>"$err_file" || rc=$?
  if [[ "$rc" == 124 ]]; then
    smoke_fail_check "$check" "exec_timeout" "cw exec timed out after ${SMOKE_EXEC_TIMEOUT_SECONDS}s on ${env_id}"
  fi
  if [[ "$rc" != 0 ]]; then
    cat "$err_file" >&2 || true
    smoke_fail_check "$check" "exec_failed" "cw exec exited ${rc} on ${env_id}"
  fi
  actual="$(tr -d '\r\n' <"$out_file")"
  if [[ "$actual" != "$expected" ]]; then
    smoke_fail_check "$check" "exec_output_mismatch" "cw exec returned '${actual}', expected '${expected}'"
  fi
}

smoke_metal_v2_logs_non_empty() {
  local check="$1" env_id="$2"
  local out_file="$SMOKE_PHASE_TMP/mv2-logs-${check}-${env_id}.out"
  local err_file="$SMOKE_PHASE_TMP/mv2-logs-${check}-${env_id}.err"
  local rc=0

  smoke_cw_timeout "$SMOKE_EXEC_TIMEOUT_SECONDS" --cloud env daemon logs "$env_id" \
    >"$out_file" 2>"$err_file" || rc=$?
  if [[ "$rc" == 124 ]]; then
    smoke_fail_check "$check" "logs_timeout" "cw env daemon logs timed out after ${SMOKE_EXEC_TIMEOUT_SECONDS}s on ${env_id}"
  fi
  if [[ "$rc" != 0 ]]; then
    cat "$err_file" >&2 || true
    smoke_fail_check "$check" "logs_failed" "cw env daemon logs exited ${rc} on ${env_id}"
  fi
  if ! grep -q '[^[:space:]]' "$out_file"; then
    smoke_fail_check "$check" "logs_empty" "cw env daemon logs returned empty output on ${env_id}"
  fi
}

smoke_phase_metal_v2_parity() {
  local run_id="$SMOKE_RUN_ID"
  local np_id="" prof_id=""
  local np_marker="mv2-noprof-${run_id}"
  local resume_marker="mv2-resume-${run_id}"
  local prof_marker="mv2-prof-${run_id}"

  smoke_verify_whoami

  # 1. --no-profile create + immediate cw exec + non-empty workspace logs
  smoke_log "metal-v2-parity: check 1 (--no-profile create + immediate cw exec + workspace logs)"
  smoke_create_env "${SMOKE_NAME_PREFIX}-mv2-np-${run_id}" np_id
  smoke_wait_env_running "$np_id"
  smoke_metal_v2_exec_marker "no_profile_exec" "$np_id" "$np_marker"
  smoke_metal_v2_logs_non_empty "workspace_logs" "$np_id"

  # 1b. Direct-UDP tailnet transport gate (prevents silent DERP fallback)
  if [[ "${SMOKE_SKIP_METAL_V2_DIRECT_UDP:-0}" != "1" ]]; then
    local tailnet_expect="${SMOKE_METAL_V2_TAILNET_EXPECT:-direct_udp}"
    local doctor_out="$SMOKE_PHASE_TMP/mv2-doctor-tailnet-${np_id}.json"
    local doctor_err="$SMOKE_PHASE_TMP/mv2-doctor-tailnet-${np_id}.err"
    local doctor_rc=0
    smoke_log "metal-v2-parity: check 1b (cw doctor tailnet --expect ${tailnet_expect})"
    smoke_cw_timeout 60 doctor tailnet "$np_id" \
      --direct-wait 20s \
      --expect "$tailnet_expect" \
      --output json >"$doctor_out" 2>"$doctor_err" || doctor_rc=$?
    if [[ "$doctor_rc" != 0 ]]; then
      cat "$doctor_err" >&2 || true
      smoke_fail_check "metal_v2_direct_udp" "tailnet_transport_regression" \
        "cw doctor tailnet --expect ${tailnet_expect} failed (exit ${doctor_rc}) on metal-v2 env ${np_id}"
    fi
  else
    smoke_log "metal-v2-parity: check 1b skipped (--skip-metal-v2-direct-udp)"
  fi

  # 2. suspend -> resume + immediate cw exec
  smoke_log "metal-v2-parity: check 2 (suspend -> resume + immediate cw exec)"
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud suspend "$np_id" >/dev/null ||
    smoke_fail_check "suspend_resume_exec" "suspend_failed" "cw suspend failed on ${np_id}"
  smoke_wait_env_state "$np_id" suspended
  smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" --cloud resume "$np_id" >/dev/null ||
    smoke_fail_check "suspend_resume_exec" "resume_failed" "cw resume failed on ${np_id}"
  smoke_wait_env_state "$np_id" running
  smoke_metal_v2_exec_marker "suspend_resume_exec" "$np_id" "$resume_marker"

  # 3. Optional --profile create + immediate cw exec
  if [[ "${SMOKE_SKIP_PROFILE:-0}" != "1" && -n "${SMOKE_PROFILE:-}" ]]; then
    smoke_log "metal-v2-parity: check 3 (--profile ${SMOKE_PROFILE} create + immediate cw exec)"
    local out_file="$SMOKE_PHASE_TMP/mv2-prof-create.json"
    local err_file="$SMOKE_PHASE_TMP/mv2-prof-create.err"
    local -a prof_args=(
      --cloud create
      --no-file --no-network
      --profile "$SMOKE_PROFILE"
      --name "${SMOKE_NAME_PREFIX}-mv2-prof-${run_id}"
      --ttl "$SMOKE_TTL"
      --yes --output json
    )
    [[ -z "${SMOKE_ACTIVE_REGION:-}" ]] || prof_args+=(--region "$SMOKE_ACTIVE_REGION")
    if ! smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" "${prof_args[@]}" >"$out_file" 2>"$err_file"; then
      cat "$err_file" >&2 || true
      smoke_fail_check "profile_exec" "create_failed" "cw create --profile failed"
    fi
    prof_id="$(jq -er '.id | select(type == "string" and test("^[A-Za-z0-9-]+$"))' "$out_file")" ||
      smoke_fail_check "profile_exec" "create_invalid_id" "cw create --profile returned invalid id"
    smoke_track_env "$prof_id"
    smoke_wait_env_running "$prof_id"
    smoke_metal_v2_exec_marker "profile_exec" "$prof_id" "$prof_marker"
  else
    smoke_log "metal-v2-parity: check 3 skipped (--skip-profile or no --profile)"
  fi

  # 4. Optional golden-restore concurrent burst
  if [[ "${SMOKE_SKIP_GOLDEN_RESTORE:-0}" != "1" ]]; then
    local burst="${SMOKE_GOLDEN_RESTORE_BURST:-2}"
    smoke_log "metal-v2-parity: check 4 (golden-restore concurrent burst x${burst})"
    local -a pids=() out_files=()
    local i gr_name gr_out gr_err gr_id gr_marker
    for ((i = 1; i <= burst; i++)); do
      gr_name="${SMOKE_NAME_PREFIX}-mv2-gr${i}-${run_id}"
      gr_out="$SMOKE_PHASE_TMP/mv2-gr-${i}.json"
      gr_err="$SMOKE_PHASE_TMP/mv2-gr-${i}.err"
      out_files+=("$gr_out")
      (
        local -a gr_args=(
          --cloud create
          --no-file --no-profile --no-network
          --name "$gr_name"
          --cpu "${SMOKE_GOLDEN_RESTORE_CPU:-2}"
          --memory "${SMOKE_GOLDEN_RESTORE_MEMORY:-8192}"
          --disk "${SMOKE_GOLDEN_RESTORE_DISK:-120}"
          --ttl "$SMOKE_TTL"
          --yes --output json
        )
        [[ -z "${SMOKE_ACTIVE_REGION:-}" ]] || gr_args+=(--region "$SMOKE_ACTIVE_REGION")
        smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" "${gr_args[@]}" >"$gr_out" 2>"$gr_err"
      ) &
      pids+=("$!")
    done

    local burst_rc=0
    for i in "${!pids[@]}"; do
      if ! wait "${pids[$i]}"; then
        burst_rc=1
      fi
      if [[ -s "${out_files[$i]}" ]]; then
        gr_id="$(jq -r '.id // empty' "${out_files[$i]}" 2>/dev/null || true)"
        [[ -z "$gr_id" ]] || smoke_track_env "$gr_id"
      fi
    done
    if [[ "$burst_rc" != 0 ]]; then
      smoke_fail_check "golden_restore_burst" "create_failed" "one or more golden-restore burst creates failed"
    fi

    for i in "${!out_files[@]}"; do
      gr_id="$(jq -er '.id | select(type == "string" and test("^[A-Za-z0-9-]+$"))' "${out_files[$i]}")" ||
        smoke_fail_check "golden_restore_burst" "create_invalid_id" "golden-restore burst create returned invalid id"
      gr_marker="mv2-gr$((i + 1))-${run_id}"
      smoke_wait_env_running "$gr_id"
      smoke_metal_v2_exec_marker "golden_restore_burst" "$gr_id" "$gr_marker"
    done
  else
    smoke_log "metal-v2-parity: check 4 skipped (--skip-golden-restore)"
  fi

  smoke_log "metal-v2-parity: passed"
}
