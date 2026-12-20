#!/usr/bin/env bash
# Local KVM walk for #6367: credential interception across suspend and
# hibernate, no-token-at-rest canary scan of the hibernate memory image,
# revocation while suspended, and multiple local VMs sharing one credential.
#
# Runs real local VMs under KVM in the isolation of
# scripts/ci/verify/lib/local-smoke-isolation.sh with a synthetic Anthropic
# API key only. Never prints any key or placeholder value.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCANNER="$ROOT/scripts/ci/verify/scan-credential-canaries.py"

die() {
  printf 'smoke-local-credentials-sleep: %s\n' "$*" >&2
  exit 1
}

# shellcheck source=scripts/ci/verify/lib/local-smoke-isolation.sh
source "$ROOT/scripts/ci/verify/lib/local-smoke-isolation.sh"

usage() {
  cat <<'USAGE' >&2
usage: smoke-local-credentials-sleep.sh --cw ABSOLUTE_PATH [--runtime-from DIR]
                                        --scratch DIR [--vms N]

Runs the local KVM credential-interception sleep/hibernate and multi-VM walk
(#6367):
  1. Creates VM 1 with a synthetic Anthropic API key in a local profile;
     verifies placeholder-only env (no canary) and proxied 401 swap.
  2. Suspends and resumes VM 1; verifies PID continuity and immediate first
     proxied request returns 401 (no drop).
  3. Hibernates VM 1; scans the hibernate memory image with
     scan-credential-canaries.py to prove zero real-canary bytes at rest;
     restores VM 1 and verifies PID continuity + immediate 401 swap.
  4. Starts additional VMs (total --vms N, default 3) sharing the same profile
     and verifies concurrent proxied 401 swaps across all VMs.
  5. Suspends VM 1, revokes the shared credential while VM 1 is suspended,
     resumes VM 1, and verifies VM 1 (first request after resume) and all
     sibling VMs refuse with 403 credential_revoked.
USAGE
}

CW=''
RUNTIME_FROM=''
SCRATCH=''
VM_COUNT=3
SMOKE_DIR=''
LOG=''
VMS=()

cleanup() {
  local status=$? vm kept
  for vm in "${VMS[@]}"; do
    smoke_cw "$CW" rm --local "$vm" --yes >>"$LOG" 2>&1 || true
  done
  smoke_isolation_end || status=1
  if [[ "$status" -ne 0 && -f "$LOG" ]]; then
    {
      echo "=== brokers.log (tail) ==="
      tail -n 40 "$SMOKE_HOME/.codewire/credentials-v1/logs.noindex/brokers.log" 2>/dev/null || true
      echo "=== supervisor.log (tail) ==="
      tail -n 40 "$SMOKE_HOME/.codewire/native-v1/logs.noindex/supervisor.log" 2>/dev/null || true
      for rlog in "$SMOKE_HOME/.codewire/native-v1/logs.noindex"/runner-*.log; do
        [[ -f "$rlog" ]] || continue
        echo "=== $(basename "$rlog") (tail) ==="
        tail -n 40 "$rlog" 2>/dev/null || true
      done
    } >>"$LOG"
    kept="$(mktemp "$SCRATCH/smoke-local-credentials-sleep.XXXXXX.log")"
    chmod 0600 "$kept"
    cat -- "$LOG" >"$kept"
    echo "smoke-local-credentials-sleep: log saved at $kept" >&2
  fi
  [[ -z "$SMOKE_DIR" ]] || rm -rf -- "$SMOKE_DIR"
  exit "$status"
}

step_fail() {
  printf '::error::%s: %s\n' "$1" "$2" >&2
  tail -n 20 "$LOG" >&2 || true
  exit 1
}

step_cw() {
  local step="$1"
  shift
  printf '$ cw %s\n' "$*" >>"$LOG"
  smoke_cw "$CW" "$@" >>"$LOG" 2>&1 || step_fail "$step" "cw $* failed"
}

vm_info_field() {
  local name="$1" expr="$2"
  smoke_cw "$CW" info --local "$name" --output json 2>>"$LOG" |
    jq -r "$expr"
}

vm_effective_state() {
  local name="$1"
  vm_info_field "$name" '
    if (.hibernated_at != null and .hibernated_at != "") or ((.hibernated_at_unix_ms // 0) > 0) then "hibernated"
    elif (.suspended_at != null and .suspended_at != "") or ((.suspended_at_unix_ms // 0) > 0) then "suspended"
    else (.state // .status // "unknown")
    end'
}

made_up_anthropic_key() {
  local suffix
  suffix="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
  printf 'sk-ant-api03-CWCANARY-%s' "$suffix"
}

probe_vm() {
  local vm="$1" label="$2"
  # shellcheck disable=SC2016
  smoke_cw "$CW" exec --in "$vm" -- sh -c '
    set -u
    body="{\"model\":\"claude-haiku-4-5\",\"max_tokens\":8,\"messages\":[{\"role\":\"user\",\"content\":\"ok\"}]}"
    o=$(mktemp); hd=$(mktemp); er=$(mktemp)
    tok="${ANTHROPIC_AUTH_TOKEN:-${ANTHROPIC_API_KEY:-}}"
    c=$(curl -sS -o "$o" -D "$hd" --max-time 30 -w "%{http_code}" \
      -H "Authorization: Bearer $tok" -H "anthropic-version: 2023-06-01" \
      -H "content-type: application/json" --data "$body" https://api.anthropic.com/v1/messages 2>"$er" || true)
    f=$(tr -d "\r" < "$hd" | awk -F": " "tolower(\$1)==\"codewire-refusal\" {print \$2}" | tail -1)
    err=""
    if [ "${c:-000}" = "000" ] && [ -s "$er" ]; then
      err=" err=$(tr "\n " "__" <"$er" | cut -c1-120)"
    fi
    rm -f "$o" "$hd" "$er"
    printf "PROBE %s http=%s refusal=%s%s\n" "$1" "${c:-000}" "${f:-none}" "$err"
  ' sh "$label" 2>>"$LOG"
}

field() { { grep -oE "(^| )$2=[^ ]*" <<<"$1" || true; } | head -1 | cut -d= -f2; }

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --cw) CW="${2:-}"; shift 2 ;;
    --runtime-from) RUNTIME_FROM="${2:-}"; shift 2 ;;
    --scratch) SCRATCH="${2:-}"; shift 2 ;;
    --vms) VM_COUNT="${2:-}"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n "$CW" && "$CW" == /* && -x "$CW" ]] || die '--cw must be an absolute path to an executable cw'
[[ -n "$SCRATCH" && -d "$SCRATCH" ]] || die '--scratch must be an existing directory'
[[ "$VM_COUNT" =~ ^[1-9][0-9]*$ ]] || die "--vms must be a positive integer: $VM_COUNT"
[[ -f "$SCANNER" ]] || die "missing scanner: $SCANNER"
for cmd in jq od python3; do
  command -v "$cmd" >/dev/null 2>&1 || die "missing required command: $cmd"
done

SMOKE_DIR="$(mktemp -d "$SCRATCH/local-cred-sleep.XXXXXX")"
chmod 0700 "$SMOKE_DIR"
LOG="$SMOKE_DIR/smoke.log"
: >"$LOG"
chmod 0600 "$LOG"

trap cleanup EXIT
smoke_isolation_begin "$SMOKE_DIR" "$LOG"

if [[ -n "$RUNTIME_FROM" ]]; then
  [[ -d "$RUNTIME_FROM" ]] || die "--runtime-from is not a directory: $RUNTIME_FROM"
  export CODEWIRE_NATIVE_ARTIFACT_ROOT="$RUNTIME_FROM"
  if [[ -f "$RUNTIME_FROM/artifacts.lock" ]]; then
    export CODEWIRE_NATIVE_ARTIFACT_LOCK="$RUNTIME_FROM/artifacts.lock"
  fi
fi

CANARY_KEY="$(made_up_anthropic_key)"
CRED_NAME="sleep-anthropic"
PROFILE_NAME="sleep-prof"
VM1="sleep-vm-1"
VMS+=("$VM1")

printf '%s' "$CANARY_KEY" |
  step_cw setup credentials --local add anthropic --name "$CRED_NAME"
step_cw setup credentials --local --profile "$PROFILE_NAME" set anthropic "$CRED_NAME"
step_cw setup create --local --name "$VM1" --no-file --profile "local:$PROFILE_NAME" --yes

VM1_ID="$(vm_info_field "$VM1" '.id // .environment_id // empty')"
[[ -n "$VM1_ID" ]] || step_fail setup "could not determine environment id for $VM1"

# --- 1. Pre-sleep check + start background ticker -------------------------------
# shellcheck disable=SC2016
pre_env="$(smoke_cw "$CW" exec --in "$VM1" -- sh -c '
  tok="${ANTHROPIC_AUTH_TOKEN:-${ANTHROPIC_API_KEY:-}}"
  ph=$(printf %s "$tok" | grep -cE "^(sk-ant-oat01-)?cwp1_[A-Za-z0-9_-]{43}$" || true)
  cn=$(printf %s "${ANTHROPIC_AUTH_TOKEN:-}${ANTHROPIC_API_KEY:-}" | grep -c CWCANARY || true)
  printf "ENV placeholder=%s canary=%s\n" "$ph" "$cn"
' 2>>"$LOG")"
printf '%s\n' "$pre_env" >>"$LOG"
[[ "$(field "$pre_env" placeholder)" == 1 && "$(field "$pre_env" canary)" == 0 ]] ||
  step_fail pre-sleep "guest env is not placeholder-only: $pre_env"

# Capture placeholder into a 0600 file on the host for canary scanning (never logged).
PLACEHOLDER_FILE="$SMOKE_DIR/placeholder"
# shellcheck disable=SC2016
smoke_cw "$CW" exec --in "$VM1" -- sh -c 'printf %s "${ANTHROPIC_AUTH_TOKEN:-${ANTHROPIC_API_KEY:-}}"' \
  >"$PLACEHOLDER_FILE" 2>>"$LOG"
chmod 0600 "$PLACEHOLDER_FILE"
PLACEHOLDER_VAL="$(cat "$PLACEHOLDER_FILE")"
[[ -n "$PLACEHOLDER_VAL" ]] || step_fail pre-sleep 'empty placeholder read from guest'

# Start background PID ticker to prove suspend and hibernate preserve live processes.
# shellcheck disable=SC2016
TICKER_PID="$(smoke_cw "$CW" exec --in "$VM1" -- sh -c '
  nohup sh -c "i=0; while :; do i=\$((i+1)); echo \$\$ \$i > /tmp/beat; sleep 1; done" </dev/null >/dev/null 2>&1 &
  echo $!
' 2>>"$LOG" | tr -d '[:space:]')"
[[ "$TICKER_PID" =~ ^[0-9]+$ ]] || step_fail pre-sleep "failed to start ticker: $TICKER_PID"

out="$(probe_vm "$VM1" pre-sleep)"
printf '%s\n' "$out" >>"$LOG"
[[ "$(field "$out" http)" == 401 && "$(field "$out" refusal)" == none ]] ||
  step_fail pre-sleep "unexpected pre-sleep probe: $out"
printf 'ok local-pre-sleep (vm=%s pid=%s http=401)\n' "$VM1" "$TICKER_PID"

# --- 2. Suspend -> Resume -------------------------------------------------------
step_cw suspend suspend --local "$VM1"
[[ "$(vm_effective_state "$VM1")" == suspended ]] ||
  step_fail suspend "VM $VM1 is not suspended (state=$(vm_effective_state "$VM1"))"
step_cw resume resume --local "$VM1"
[[ "$(vm_effective_state "$VM1")" == running ]] ||
  step_fail resume "VM $VM1 is not running after resume (state=$(vm_effective_state "$VM1"))"

# shellcheck disable=SC2016
post_susp_pid="$(smoke_cw "$CW" exec --in "$VM1" -- awk '{print $1}' /tmp/beat 2>>"$LOG" | tr -d '[:space:]')"
[[ "$post_susp_pid" == "$TICKER_PID" ]] ||
  step_fail suspend "ticker PID changed across suspend ($TICKER_PID -> $post_susp_pid)"

out="$(probe_vm "$VM1" post-suspend)"
printf '%s\n' "$out" >>"$LOG"
[[ "$(field "$out" http)" == 401 && "$(field "$out" refusal)" == none ]] ||
  step_fail suspend "first request after suspend resume failed: $out"
printf 'ok local-suspend-resume (pid=%s http=401)\n' "$post_susp_pid"

# --- 3. Hibernate -> No-Token-At-Rest Scan -> Restore ---------------------------
step_cw hibernate hibernate --local "$VM1"
[[ "$(vm_effective_state "$VM1")" == hibernated ]] ||
  step_fail hibernate "VM $VM1 is not hibernated (state=$(vm_effective_state "$VM1"))"

VM_DIR="$SMOKE_HOME/.codewire/native-v1/engine.noindex/vms/$VM1_ID"
HIB_DIR="$VM_DIR/hibernate"
CKPT_DIR="$VM_DIR/checkpoints/in"
[[ -d "$HIB_DIR" ]] || step_fail hibernate "hibernate directory missing: $HIB_DIR"
[[ -d "$CKPT_DIR" ]] || step_fail hibernate "hibernate checkpoint memory directory missing: $CKPT_DIR"

SCANNED_TSV="$SMOKE_DIR/hibernate-scanned.tsv"
FINDINGS_TSV="$SMOKE_DIR/hibernate-findings.tsv"
printf 'real_canary\t%s\nplaceholder\t%s\n' "$CANARY_KEY" "$PLACEHOLDER_VAL" |
  python3 "$SCANNER" --scanned "$SCANNED_TSV" "$HIB_DIR" "$CKPT_DIR" >"$FINDINGS_TSV" 2>>"$LOG"

scanned_files="$(wc -l <"$SCANNED_TSV")"
scanned_bytes="$(awk -F'\t' '{s+=$2} END {print s+0}' "$SCANNED_TSV")"
[[ "$scanned_files" -gt 0 && "$scanned_bytes" -gt 1048576 ]] ||
  step_fail hibernate "hibernate scan read too little: files=$scanned_files bytes=$scanned_bytes"

canary_hits="$(awk -F'\t' '$1 == "real_canary" {c++} END {print c+0}' "$FINDINGS_TSV")"
placeholder_hits="$(awk -F'\t' '$1 == "placeholder" {c++} END {print c+0}' "$FINDINGS_TSV")"
[[ "$canary_hits" == 0 ]] ||
  step_fail hibernate "CRITICAL: real canary found in hibernate memory image ($canary_hits hits)"
printf 'ok local-hibernate-canary-scan (files=%s bytes=%s real_canary_hits=0 placeholder_hits=%s)\n' \
  "$scanned_files" "$scanned_bytes" "$placeholder_hits"

step_cw restore start --local "$VM1"
[[ "$(vm_effective_state "$VM1")" == running ]] ||
  step_fail restore "VM $VM1 is not running after hibernate restore (state=$(vm_effective_state "$VM1"))"

# shellcheck disable=SC2016
post_hib_pid="$(smoke_cw "$CW" exec --in "$VM1" -- awk '{print $1}' /tmp/beat 2>>"$LOG" | tr -d '[:space:]')"
[[ "$post_hib_pid" == "$TICKER_PID" ]] ||
  step_fail restore "ticker PID changed across hibernate ($TICKER_PID -> $post_hib_pid; fell back to cold boot?)"

out="$(probe_vm "$VM1" post-hibernate)"
printf '%s\n' "$out" >>"$LOG"
[[ "$(field "$out" http)" == 401 && "$(field "$out" refusal)" == none ]] ||
  step_fail restore "first request after hibernate restore failed: $out"
printf 'ok local-hibernate-restore (pid=%s http=401)\n' "$post_hib_pid"

# --- 4. Multi-VM shared credential ----------------------------------------------
for i in $(seq 2 "$VM_COUNT"); do
  vm="sleep-vm-$i"
  VMS+=("$vm")
  step_cw multi-vm create --local --name "$vm" --no-file --profile "local:$PROFILE_NAME" --yes
done

pids=()
for vm in "${VMS[@]}"; do
  probe_vm "$vm" "multi-$vm" >"$SMOKE_DIR/probe-$vm.out" &
  pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid" || true; done

for vm in "${VMS[@]}"; do
  out="$(cat "$SMOKE_DIR/probe-$vm.out")"
  printf '%s\n' "$out" >>"$LOG"
  [[ "$(field "$out" http)" == 401 && "$(field "$out" refusal)" == none ]] ||
    step_fail multi-vm "VM $vm failed concurrent shared-credential probe: $out"
done
printf 'ok local-multi-vm-shared (vms=%s all http=401)\n' "${#VMS[@]}"

# --- 5. Revoke while VM 1 is suspended ------------------------------------------
step_cw revoke suspend --local "$VM1"
[[ "$(vm_effective_state "$VM1")" == suspended ]] ||
  step_fail revoke "VM $VM1 is not suspended before revoke (state=$(vm_effective_state "$VM1"))"

step_cw revoke credentials --local revoke "$CRED_NAME" --yes
step_cw revoke resume --local "$VM1"
[[ "$(vm_effective_state "$VM1")" == running ]] ||
  step_fail revoke "VM $VM1 is not running after resume (state=$(vm_effective_state "$VM1"))"

for vm in "${VMS[@]}"; do
  out="$(probe_vm "$vm" "revoked-$vm")"
  printf '%s\n' "$out" >>"$LOG"
  [[ "$(field "$out" http)" == 403 && "$(field "$out" refusal)" == credential_revoked ]] ||
    step_fail revoke "VM $vm did not refuse 403 credential_revoked after revoke: $out"
done
printf 'ok local-revoke-while-suspended (vms=%s all http=403 refusal=credential_revoked)\n' "${#VMS[@]}"
