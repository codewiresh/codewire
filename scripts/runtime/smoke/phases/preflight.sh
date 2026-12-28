#!/usr/bin/env bash
# Preflight phases: kube, public, and basic authenticated check.

smoke_curl_status() {
  local url="$1"
  curl -sS -o /dev/null -w '%{http_code}' "$url"
}

smoke_assert_http_status() {
  local label="$1" url="$2"
  shift 2
  local status allowed
  status="$(smoke_curl_status "$url")"
  for allowed in "$@"; do
    if [[ "$status" == "$allowed" ]]; then
      printf '%-28s %s %s\n' "$label" "$status" "$url"
      return 0
    fi
  done
  smoke_die "$label returned HTTP $status for $url; expected one of: $*"
}

smoke_phase_kube() {
  local deployment ns ctx
  smoke_require_cmd kubectl
  if [[ "$SMOKE_ENV" == "prod" ]]; then
    ctx="${KUBE_CONTEXT:-csrke2}"
    ns="${PROD_NAMESPACE:-prod}"
  else
    ctx="${KUBE_CONTEXT:-codewire-dev}"
    ns="${CODEWIRE_SERVER_NAMESPACE:-dev}"
  fi
  smoke_log "checking rollouts in namespace $ns on context $ctx"
  for deployment in \
    codewire-orchestration \
    codewire-billing \
    codewire-idp \
    codewire-mesh \
    codewire-derp
  do
    kubectl --context "$ctx" -n "$ns" rollout status "deployment/$deployment" --timeout=300s
  done
  kubectl --context "$ctx" -n "$ns" get deploy,svc
}

smoke_phase_public() {
  local server_url="$SMOKE_ACTIVE_SERVER_URL"
  local idp_url="${SMOKE_IDP_URL:-$server_url}"
  local derp_url="$SMOKE_DERP_URL"
  smoke_require_cmd curl
  smoke_require_cmd jq

  smoke_log "checking public endpoints for $SMOKE_ENV ($server_url)"
  smoke_assert_http_status "dashboard healthz" "$server_url/healthz" 204
  smoke_assert_http_status "platform readyz" "$server_url/readyz" 200

  curl -fsS "$idp_url/.well-known/openid-configuration" |
    jq -e --arg issuer "$idp_url" '.issuer == $issuer' >/dev/null ||
    smoke_die "idp discovery issuer mismatch for $idp_url"
  printf '%-28s %s %s\n' "idp discovery" "ok" "$idp_url/.well-known/openid-configuration"

  smoke_assert_http_status "derp latency" "$derp_url/derp/latency-check" 200
}

smoke_basic_wait_running() {
  local env_id="$1"
  local deadline info state error_reason
  deadline=$(( $(smoke_seconds_now) + SMOKE_TIMEOUT_SECONDS ))
  info="$SMOKE_PHASE_TMP/basic-info-${env_id}.json"

  while (( $(smoke_seconds_now) < deadline )); do
    if smoke_cw_timeout 30 info "$env_id" --output json >"$info" 2>/dev/null; then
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

smoke_phase_basic() {
  local env_id="" created_env_id="" tmp_local remote_path="/workspace/.codewire-smoke-basic"
  local -a origin=()
  local create_out create_err rc=0

  smoke_verify_whoami
  printf '%-28s %s\n' "cw whoami" "ok"

  if [[ -n "${SMOKE_EXISTING_ENV_ID:-}" ]]; then
    env_id="$SMOKE_EXISTING_ENV_ID"
    smoke_log "using existing environment $env_id"
  else
    create_out="$SMOKE_PHASE_TMP/basic-create.json"
    create_err="$SMOKE_PHASE_TMP/basic-create.err"
    [[ -z "${SMOKE_PRESET:-}" ]] || origin+=(--preset "$SMOKE_PRESET")
    [[ -z "${SMOKE_REPO:-}" ]] || origin+=(--repo "$SMOKE_REPO")
    [[ -z "${SMOKE_ACTIVE_REGION:-}" ]] || origin+=(--region "$SMOKE_ACTIVE_REGION")

    smoke_log "creating bare smoke environment ${SMOKE_NAME}"
    if ! smoke_cw_timeout "$SMOKE_TIMEOUT_SECONDS" create \
        --no-file \
        --no-profile \
        ${origin[@]+"${origin[@]}"} \
        --name "$SMOKE_NAME" \
        --ttl "$SMOKE_TTL" \
        --no-network \
        --no-wait \
        --yes \
        --output json >"$create_out" 2>"$create_err"; then
      sed 's/[[:cntrl:]]//g' "$create_out" "$create_err" >&2 || true
      smoke_die "cw create failed"
    fi
    env_id="$(jq -r '.id // empty' "$create_out" 2>/dev/null || true)"
    if [[ -z "$env_id" ]]; then
      sed 's/[[:cntrl:]]//g' "$create_out" "$create_err" >&2 || true
      smoke_die "failed to read environment ID from cw create --output json"
    fi
    created_env_id="$env_id"
  fi

  _basic_run_checks() {
    smoke_basic_wait_running "$env_id"
    smoke_cw_timeout "$SMOKE_EXEC_TIMEOUT_SECONDS" run --no-tty --in "$env_id" -- pwd >/dev/null
    tmp_local="$SMOKE_PHASE_TMP/basic-cp.txt"
    printf 'smoke-basic-%s\n' "$SMOKE_ENV" >"$tmp_local"
    smoke_cw_timeout 60 cp "$tmp_local" "${env_id}:${remote_path}" >/dev/null
    smoke_cw_timeout "$SMOKE_EXEC_TIMEOUT_SECONDS" run --no-tty --in "$env_id" -- \
      sh -lc "test \"\$(cat '$remote_path')\" = 'smoke-basic-${SMOKE_ENV}'"
    smoke_cw_timeout 60 doctor tailnet "$env_id" --output json --expect any >/dev/null
  }

  _basic_run_checks || rc=$?
  if [[ -n "$created_env_id" && "${SMOKE_KEEP_ENV:-0}" != "1" ]]; then
    smoke_cw_timeout "$SMOKE_CLEANUP_TIMEOUT_SECONDS" rm "$created_env_id" --yes >/dev/null || rc=1
  fi
  ((rc == 0)) || exit "$rc"
  smoke_log "basic smoke passed for $env_id"
}
