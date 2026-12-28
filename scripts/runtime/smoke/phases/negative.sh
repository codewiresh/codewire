#!/usr/bin/env bash
# Fast-fail negative-path checks:
#   Verify incompatible creates/restores fail fast with actionable error
#   messages instead of hanging in creating or surfacing 5xx/generic errors.

smoke_assert_fast_fail_create() {
  local label="$1"
  shift
  local out_file="$SMOKE_PHASE_TMP/neg-${label}.out"
  local err_file="$SMOKE_PHASE_TMP/neg-${label}.err"
  local rc=0 bad_id=""
  local -a cmd_args=(
    --cloud create
    --no-file --no-profile --no-network
    --ttl "$SMOKE_TTL"
    --yes --output json
    "$@"
  )
  [[ -z "${SMOKE_ACTIVE_REGION:-}" ]] || cmd_args+=(--region "$SMOKE_ACTIVE_REGION")

  : >"$out_file"
  : >"$err_file"
  smoke_cw_timeout 45 "${cmd_args[@]}" >"$out_file" 2>"$err_file" || rc=$?
  if [[ "$rc" == 0 ]]; then
    bad_id="$(jq -r '.id // empty' "$out_file" 2>/dev/null || true)"
    [[ -z "$bad_id" ]] || smoke_track_env "$bad_id"
    smoke_die "negative(${label}): expected fast-fail rejection, but create succeeded (${bad_id:-unknown})"
  fi
  if [[ "$rc" == 124 ]]; then
    smoke_die "negative(${label}): create hung past 45s instead of failing fast"
  fi
  if smoke_has_fatal_error_signal "$err_file" "$out_file"; then
    cat "$err_file" >&2 || true
    smoke_die "negative(${label}): failed with 5xx/timeout/panic instead of actionable client error"
  fi
  if [[ ! -s "$err_file" && ! -s "$out_file" ]]; then
    smoke_die "negative(${label}): failed with empty error message"
  fi
  smoke_log "negative(${label}): fast-fail rejection verified"
}

smoke_phase_negative() {
  local run_id="$SMOKE_RUN_ID"
  smoke_verify_whoami

  # 1. Non-existent snapshot reference must fail fast with actionable error.
  smoke_assert_fast_fail_create "missing-snapshot" \
    --name "${SMOKE_NAME_PREFIX}-neg-snap-${run_id}" \
    --snapshot "nonexistent-smoke-snapshot-${run_id}"

  # 2. Invalid/malformed image reference must fail fast with actionable error.
  smoke_assert_fast_fail_create "invalid-image" \
    --name "${SMOKE_NAME_PREFIX}-neg-img-${run_id}" \
    --image "invalid://not-a-valid-oci-ref!!!"

  smoke_log "negative: all fast-fail checks passed"
}
