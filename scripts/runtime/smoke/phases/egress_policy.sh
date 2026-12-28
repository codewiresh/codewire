#!/usr/bin/env bash
# Egress policy enforcement phase:
#   1. --policy open: verify outbound HTTPS reaches the probe host.
#   2. --policy locked: verify outbound HTTPS is refused and `cw --cloud policy log`
#      records the refusal audit (when hosted egress enforcement is enabled).
#   3. Disposable allowlist policy (`cw --cloud policy create <name> --from locked
#      --allow <allow-host>`): verify allowed host succeeds and non-allowed host
#      is refused, then remove the disposable policy on cleanup.

smoke_egress_probe_cmd() {
  local host="$1"
  local q_url
  q_url="$(smoke_shell_quote "https://${host}/")"
  printf 'curl -fsS --connect-timeout 8 --max-time 15 -o /dev/null %s' "$q_url"
}

smoke_phase_egress() {
  local run_id="$SMOKE_RUN_ID"
  local allow_host="${SMOKE_EGRESS_ALLOW_HOST:-example.com}"
  local deny_host="${SMOKE_EGRESS_DENY_HOST:-example.org}"
  local open_id="" locked_id="" allowlist_id=""
  local policy_name="${SMOKE_NAME_PREFIX}-egress-${run_id}"
  local probe_out="$SMOKE_PHASE_TMP/egress-probe.out"
  local probe_err="$SMOKE_PHASE_TMP/egress-probe.err"
  local log_out="$SMOKE_PHASE_TMP/egress-policy-log.json"
  local pol_out="$SMOKE_PHASE_TMP/egress-policy-create.out"
  local pol_err="$SMOKE_PHASE_TMP/egress-policy-create.err"
  local rc=0

  smoke_verify_whoami

  # 1. Open policy allows outbound HTTPS.
  smoke_log "egress: creating open-policy sandbox"
  smoke_create_env "${SMOKE_NAME_PREFIX}-eg-open-${run_id}" open_id --policy open
  smoke_wait_env_running "$open_id"
  smoke_exec_in_env "$open_id" "$(smoke_egress_probe_cmd "$allow_host")" >/dev/null ||
    smoke_die "egress: open policy sandbox failed to reach https://${allow_host}/"

  # 2. Locked policy refuses outbound HTTPS and records refusal in policy log.
  smoke_log "egress: creating locked-policy sandbox"
  smoke_create_env "${SMOKE_NAME_PREFIX}-eg-lock-${run_id}" locked_id --policy locked
  smoke_wait_env_running "$locked_id"

  : >"$probe_out"
  : >"$probe_err"
  rc=0
  smoke_exec_in_env "$locked_id" "$(smoke_egress_probe_cmd "$deny_host")" \
    >"$probe_out" 2>"$probe_err" || rc=$?
  if [[ "$rc" == 0 ]]; then
    smoke_die "egress: locked policy sandbox unexpectedly reached https://${deny_host}/"
  fi

  : >"$log_out"
  : >"$probe_err"
  rc=0
  smoke_cw_timeout 30 --cloud policy log "$locked_id" --since 15m --output json \
    >"$log_out" 2>"$probe_err" || rc=$?
  if [[ "$rc" != 0 ]]; then
    if smoke_is_egress_enforcement_disabled "$probe_err" "$log_out"; then
      smoke_log "egress: policy log unavailable (hosted egress enforcement disabled on target)"
    else
      cat "$probe_err" >&2 || true
      smoke_die "egress: cw policy log failed for locked sandbox $locked_id"
    fi
  else
    jq -e --arg host "$deny_host" '
      if type == "array" then
        length > 0 and any(.[]; tostring | ascii_downcase | contains($host | ascii_downcase))
      elif type == "object" then
        ((.entries // .refusals // .events // []) | length > 0 and any(.[]; tostring | ascii_downcase | contains($host | ascii_downcase)))
      else
        false
      end
    ' "$log_out" >/dev/null ||
      smoke_die "egress: cw policy log did not record refusal for ${deny_host}"
    smoke_log "egress: locked policy refusal audit verified for ${deny_host}"
  fi

  # 3. Disposable allowlist policy: allow_host permitted, deny_host refused.
  smoke_log "egress: creating disposable allowlist policy ${policy_name} (allow=${allow_host})"
  : >"$pol_out"
  : >"$pol_err"
  rc=0
  smoke_cw_timeout 30 --cloud policy create "$policy_name" \
    --from locked --allow "$allow_host" --output json \
    >"$pol_out" 2>"$pol_err" || rc=$?
  if [[ "$rc" != 0 ]]; then
    if smoke_is_egress_enforcement_disabled "$pol_err" "$pol_out"; then
      smoke_log "egress: disposable policy creation skipped (hosted egress disabled)"
      return 0
    fi
    cat "$pol_err" >&2 || true
    smoke_die "egress: cw policy create failed for $policy_name"
  fi
  smoke_track_policy "$policy_name"

  smoke_create_env "${SMOKE_NAME_PREFIX}-eg-allow-${run_id}" allowlist_id --policy "$policy_name"
  smoke_wait_env_running "$allowlist_id"

  smoke_exec_in_env "$allowlist_id" "$(smoke_egress_probe_cmd "$allow_host")" >/dev/null ||
    smoke_die "egress: allowlist policy ${policy_name} blocked permitted host ${allow_host}"

  rc=0
  smoke_exec_in_env "$allowlist_id" "$(smoke_egress_probe_cmd "$deny_host")" >/dev/null 2>&1 || rc=$?
  if [[ "$rc" == 0 ]]; then
    smoke_die "egress: allowlist policy ${policy_name} unexpectedly allowed ${deny_host}"
  fi

  smoke_log "egress: open, locked + refusal audit, and allowlist policy checks passed"
}
