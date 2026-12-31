#!/usr/bin/env bash
# Hermetic fixture tests for scripts/runtime/dev/core-lifecycle-journey.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SMOKE="$ROOT/scripts/runtime/dev/smoke-dev.sh"
JOURNEY="$ROOT/scripts/runtime/dev/core-lifecycle-journey.sh"
WRAPPER="$ROOT/scripts/ci/verify/runtime-dev-smoke.sh"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/codewire-core-lifecycle-tests.XXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT

fail() {
  printf 'test-core-lifecycle-journey: FAIL: %s\n' "$*" >&2
  exit 1
}

bash -n "$JOURNEY"
bash -n "$SMOKE"
bash -n "$WRAPPER"

# 1. runtime-dev-smoke.sh enables core-lifecycle, app-preview, and resize-guest by default.
test_wrapper_defaults() {
  local root="$TMP/wrapper-root" out err
  mkdir -p "$root/scripts/ci/verify" "$root/scripts/runtime/dev"
  cp "$WRAPPER" "$root/scripts/ci/verify/runtime-dev-smoke.sh"
  cat >"$root/scripts/runtime/dev/smoke-dev.sh" <<'EOF'
#!/usr/bin/env bash
printf 'core=%s preview=%s resize=%s\n' \
  "$SMOKE_CORE_LIFECYCLE" "$SMOKE_APP_PREVIEW" "$SMOKE_RESIZE_GUEST"
EOF
  chmod 0755 "$root/scripts/runtime/dev/smoke-dev.sh"

  out="$(
    env -u SMOKE_CORE_LIFECYCLE -u SMOKE_APP_PREVIEW -u SMOKE_RESIZE_GUEST \
      CODEWIRE_SERVER_URL=https://dev.example.invalid \
      EXPECTED_CODEWIRE_DEV_SERVER_URL=https://dev.example.invalid \
      SMOKE_SKIP_KUBE=1 \
      "$root/scripts/ci/verify/runtime-dev-smoke.sh" 2>/dev/null
  )" || fail "wrapper default invocation failed"
  [[ "$out" == "core=1 preview=1 resize=1" ]] ||
    fail "wrapper did not enable core-lifecycle, app-preview, and resize-guest by default: $out"

  err="$TMP/wrapper-bad-core.err"
  if env CODEWIRE_SERVER_URL=https://dev.example.invalid \
    EXPECTED_CODEWIRE_DEV_SERVER_URL=https://dev.example.invalid \
    SMOKE_SKIP_KUBE=1 SMOKE_CORE_LIFECYCLE=yes \
    "$root/scripts/ci/verify/runtime-dev-smoke.sh" >/dev/null 2>"$err"; then
    fail "wrapper accepted SMOKE_CORE_LIFECYCLE=yes"
  fi
  grep -Fq 'SMOKE_CORE_LIFECYCLE must be 0 or 1' "$err" ||
    fail "wrapper did not report invalid SMOKE_CORE_LIFECYCLE"
}

# Build a reusable mock harness for run_core_lifecycle_smoke.
run_journey_case() {
  local case_name="$1" fail_at="${2:-none}"
  local case_dir="$TMP/$case_name"
  mkdir -p "$case_dir/guest-fs"
  local log_file="$case_dir/calls.log"
  : >"$log_file"

  (
    set --
    # shellcheck disable=SC1090
    source "$SMOKE"
    # shellcheck disable=SC2034 # Consumed by sourced smoke-dev.sh / core-lifecycle-journey.sh.
    declare TMPDIR_SMOKE="$case_dir" \
      ENV_ID="00000000-0000-4000-8000-0000000000aa" \
      CODEWIRE_SERVER_URL="https://dev.example.invalid" \
      CODEWIRE_API_KEY="cw_test_synthetic_key" \
      SMOKE_EXISTING_ENV_ID="" \
      SMOKE_TTL="1h" \
      SMOKE_IMAGE="workspace" \
      SMOKE_ISOLATION_TIER="standard" \
      SMOKE_CPU="2000" \
      SMOKE_MEMORY="4096" \
      SMOKE_DISK="10" \
      SMOKE_TIMEOUT_SECONDS="30" \
      SMOKE_CORE_LIFECYCLE_OCI_IMAGE="ubuntu:24.04" \
      SMOKE_CORE_LIFECYCLE_VOLUME_SIZE_GIB="1" \
      SMOKE_CORE_LIFECYCLE_VOLUME_MOUNT_PATH="/mnt/smoke-vol" \
      CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS=""
    FAIL_AT="$fail_at"
    CALL_LOG="$log_file"
    GUEST_FS="$case_dir/guest-fs"

    # shellcheck disable=SC2329 # Invoked by sourced core-lifecycle-journey.sh.
    wait_environment() {
      printf 'wait_env:%s\n' "$ENV_ID" >>"$CALL_LOG"
      if [[ "$FAIL_AT" == "fork_wait_die" && "$ENV_ID" == "fork-1" ]]; then
        die "simulated wait_environment failure on child fork"
      fi
    }
    # shellcheck disable=SC2329 # Invoked by sourced core-lifecycle-journey.sh.
    wait_for_cw_run() { printf 'wait_run:%s\n' "$ENV_ID" >>"$CALL_LOG"; }

    # shellcheck disable=SC2329 # Invoked by sourced core-lifecycle-journey.sh.
    run_cw_session_script() {
      local script="$1"
      printf 'exec:%s\n' "$ENV_ID" >>"$CALL_LOG"
      case "$script" in
        *fork-marker-*)
          if [[ "$ENV_ID" == "00000000-0000-4000-8000-0000000000aa" ]]; then
            printf 'fork-marker-0000000000004000\n' >"$GUEST_FS/fork-marker"
          else
            [[ "$(cat "$GUEST_FS/fork-marker")" == "fork-marker-0000000000004000" ]]
          fi
          ;;
        *pause-marker-*)
          if [[ "$script" == *"> "* ]]; then
            printf 'pause-marker-0000000000004000\n' >"$GUEST_FS/pause-marker"
          else
            [[ "$(cat "$GUEST_FS/pause-marker")" == "pause-marker-0000000000004000" ]]
          fi
          ;;
        *ckpt-before-*)
          if [[ "$script" == *"> "* ]]; then
            printf 'ckpt-before-0000000000004000\n' >"$GUEST_FS/ckpt-marker"
          else
            [[ "$(cat "$GUEST_FS/ckpt-marker")" == "ckpt-before-0000000000004000" ]]
          fi
          ;;
        *ckpt-after-*)
          printf 'ckpt-after-0000000000004000\n' >"$GUEST_FS/ckpt-marker"
          ;;
        *vol-marker-*)
          if [[ "$script" == *"> "* ]]; then
            printf 'vol-marker-0000000000004000\n' >"$GUEST_FS/vol-marker"
          else
            [[ "$(cat "$GUEST_FS/vol-marker")" == "vol-marker-0000000000004000" ]]
          fi
          ;;
        *custom-oci-ok*)
          if [[ "$FAIL_AT" == "oci_exec" ]]; then return 1; fi
          ;;
      esac
    }

    # shellcheck disable=SC2329 # Invoked by sourced core-lifecycle-journey.sh.
    cw_with_timeout() {
      shift # duration
      if [[ "${1:-}" == "--cloud" ]]; then shift; fi
      local cmd="${1:-}"
      shift || true
      printf 'cw:%s:%s\n' "$cmd" "$*" >>"$CALL_LOG"
      case "$cmd" in
        info)
          if [[ "$1" == "core-fork-0000000000004000" && "$FAIL_AT" == "live_unavailable" ]]; then
            printf '{"id":"failed-fork-1","name":"core-fork-0000000000004000","state":"error","error_code":"live_fork_unavailable"}\n'
          else
            printf '{"id":"%s","org_id":"org-test-123"}\n' "$1"
          fi
          ;;
        snapshot)
          local sub="$1"; shift
          case "$sub" in
            create)
              printf '{"id":"snap-1","name":"core-snap-0000000000004000","source_environment_id":"%s","state":"ready"}\n' "$1"
              ;;
            ls)
              printf '[{"id":"snap-1","name":"core-snap-0000000000004000","source_environment_id":"00000000-0000-4000-8000-0000000000aa","state":"ready"}]\n'
              ;;
            rm)
              return 0
              ;;
          esac
          ;;
        fork)
          if [[ "$FAIL_AT" == "fork" ]]; then
            printf 'error: HTTP 503 Service Unavailable\n' >&2
            return 1
          fi
          if [[ "$FAIL_AT" == "live_unavailable" ]]; then
            printf 'error: fork core-fork-0000000000004000 failed (error): failed to capture a live VM checkpoint for the fork\n' >&2
            return 1
          fi
          if [[ "$FAIL_AT" == "fork_503_masked" ]]; then
            printf 'error: HTTP 503 Service Unavailable: live_fork_unavailable\n' >&2
            return 1
          fi
          printf '{"id":"fork-1","name":"core-fork-0000000000004000","source_environment_id":"%s"}\n' "$1"
          ;;
        suspend|resume)
          return 0
          ;;
        checkpoint)
          local sub="$1"; shift
          case "$sub" in
            create)
              if [[ "$FAIL_AT" == "live_unavailable" ]]; then
                printf 'error: VM checkpoint core-ckpt-0000000000004000 was not kept: the runtime could not capture a live memory checkpoint\n' >&2
                return 1
              fi
              if [[ "$FAIL_AT" == "ckpt_503" ]]; then
                printf 'error: HTTP 503 Service Unavailable\n' >&2
                return 1
              fi
              printf '{"id":"ckpt-1","name":"core-ckpt-0000000000004000","source_environment_id":"%s"}\n' "$1"
              ;;
            ls)
              if [[ "$FAIL_AT" == "live_unavailable" ]]; then
                printf '[{"id":"failed-ckpt-1","name":"core-ckpt-0000000000004000","state":"failed","failure_code":"live_checkpoint_unavailable"}]\n'
              else
                printf '[{"id":"ckpt-1","name":"core-ckpt-0000000000004000"}]\n'
              fi
              ;;
            restore)
              if [[ "$FAIL_AT" == "checkpoint_restore" ]]; then return 1; fi
              printf 'ckpt-before-0000000000004000\n' >"$GUEST_FS/ckpt-marker"
              printf '{"restored":true}\n'
              ;;
            rm)
              return 0
              ;;
          esac
          ;;
        cp)
          local src="$1" dst="$2"
          if [[ "$dst" == *:* ]]; then
            cp "$src" "$GUEST_FS/uploaded-file"
          else
            cp "$GUEST_FS/uploaded-file" "$dst"
          fi
          ;;
        create)
          if [[ "$*" == *"--snapshot snap-1"* ]]; then
            printf '{"id":"clone-1","name":"core-fork-0000000000004000"}\n'
          else
            printf '{"id":"oci-1","name":"core-oci-0000000000004000"}\n'
          fi
          ;;
        rm)
          return 0
          ;;
        *)
          return 1
          ;;
      esac
    }

    # shellcheck disable=SC2329,SC2034 # Invoked by sourced core-lifecycle-journey.sh; sets shared RPC status.
    core_lifecycle_connect_rpc() {
      local service="$1" method="$2" payload_file="$3" out_file="$4"
      printf 'rpc:%s/%s\n' "$service" "$method" >>"$CALL_LOG"
      jq -nc --arg rpc "${service}/${method}" --slurpfile payload "$payload_file" \
        '{rpc: $rpc, payload: ($payload[0] // {})}' >>"$case_dir/rpc-payloads.jsonl"
      case "${service}/${method}" in
        codewire.v1.VolumeService/CreateVolume)
          printf '{"volume":{"id":"vol-1","name":"core-vol-0000000000004000","state":"VOLUME_STATE_AVAILABLE"}}\n' >"$out_file"
          ;;
        codewire.v1.VolumeService/GetVolume)
          printf '{"volume":{"id":"vol-1","state":"VOLUME_STATE_AVAILABLE"}}\n' >"$out_file"
          ;;
        codewire.v1.VolumeService/DeleteVolume)
          printf '{}\n' >"$out_file"
          ;;
        codewire.v1.EnvironmentService/CreateEnvironment)
          # Validate canonical CreateEnvironmentRequest proto shape (no removed top-level fields,
          # valid OCI image ref rather than bare CLI alias "workspace", and required workingDirectory).
          jq -e '
            (.orgId == "org-test-123")
            and (.isolationTier == "ISOLATION_TIER_STANDARD")
            and (.projectSpec.schemaVersion == 1)
            and (.projectSpec.image | test("^ghcr\\.io/codewiresh/workspace@sha256:[0-9a-f]{64}$"))
            and (.projectSpec.workingDirectory == "/workspace")
            and (.projectSpec.resources.cpuMillicores == 2000)
            and (.projectSpec.resources.memoryMib == 4096)
            and (.projectSpec.resources.diskGib == 10)
            and (has("image") | not)
            and (has("cpuMillicores") | not)
            and (has("memoryMb") | not)
            and (has("diskGb") | not)
            and ((.volumes | length) == 1)
            and (.volumes[0].volumeId == "vol-1")
            and (.volumes[0].mountPath == "/mnt/smoke-vol")
            and (.volumes[0].readOnly == false)
          ' "$payload_file" >/dev/null || {
            CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS="400"
            printf '{"code":"invalid_argument","message":"invalid CreateEnvironmentRequest payload"}\n' >"$out_file"
            return 1
          }
          local env_name
          env_name="$(jq -r '.name' "$payload_file")"
          if [[ "$env_name" == *"-a-"* ]]; then
            case "$FAIL_AT" in
              vol_require_metal_v2)
                CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS="400"
                printf '{"code":"failed_precondition","message":"persistent volumes require the metal-v2 runtime"}\n' >"$out_file"
                return 1
                ;;
              vol_500)
                CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS="500"
                printf '{"code":"internal","message":"HTTP 500 internal server error: volumes_require_metal_v2"}\n' >"$out_file"
                return 1
                ;;
              vol_400_invalid)
                CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS="400"
                printf '{"code":"invalid_argument","message":"unknown field image"}\n' >"$out_file"
                return 1
                ;;
            esac
            CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS="200"
            printf '{"environment":{"id":"vol-env-a","name":"%s"}}\n' "$env_name" >"$out_file"
          else
            if [[ "$FAIL_AT" == "vol_reattach" ]]; then
              CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS="500"
              printf '{"code":"internal","message":"reattach failed"}\n' >"$out_file"
              return 1
            fi
            CORE_LIFECYCLE_LAST_RPC_HTTP_STATUS="200"
            printf '{"environment":{"id":"vol-env-b","name":"%s"}}\n' "$env_name" >"$out_file"
          fi
          ;;
        codewire.v1.FileService/StatFile)
          local sz
          sz="$(wc -c <"$GUEST_FS/uploaded-file" | tr -d '[:space:]')"
          printf '{"entry":{"name":".cw-core-lifecycle-file-0000000000004000.txt","size":"%s","isDir":false}}\n' "$sz" >"$out_file"
          ;;
        codewire.v1.FileService/ListFiles)
          printf '{"entries":[{"name":".cw-core-lifecycle-file-0000000000004000.txt","size":"46","isDir":false}]}\n' >"$out_file"
          ;;
        *)
          return 1
          ;;
      esac
    }

    trap 'cleanup_core_lifecycle_journey || true; printf "exit_env_id:%s\n" "$ENV_ID" >>"$CALL_LOG"' EXIT
    run_core_lifecycle_smoke
  ) >"$case_dir/out" 2>"$case_dir/err"
}

test_wrapper_defaults

# 2. Happy path exercises all 5 Tier 1 flows and cleans up every resource.
run_journey_case happy none || fail "happy path failed: $(cat "$TMP/happy/err")"
for expected in \
  'cw:snapshot:create' \
  'cw:snapshot:ls' \
  'cw:fork:' \
  'cw:rm:--yes fork-1' \
  'cw:snapshot:rm snap-1' \
  'cw:suspend:' \
  'cw:resume:' \
  'cw:checkpoint:create' \
  'cw:checkpoint:ls' \
  'cw:checkpoint:restore ckpt-1' \
  'cw:checkpoint:rm ckpt-1' \
  'rpc:codewire.v1.VolumeService/CreateVolume' \
  'rpc:codewire.v1.EnvironmentService/CreateEnvironment' \
  'cw:rm:--yes vol-env-a' \
  'cw:rm:--yes vol-env-b' \
  'rpc:codewire.v1.VolumeService/DeleteVolume' \
  'cw:cp:' \
  'rpc:codewire.v1.FileService/StatFile' \
  'rpc:codewire.v1.FileService/ListFiles' \
  'cw:create:--name core-oci-0000000000004000 --image ubuntu:24.04' \
  'cw:rm:--yes oci-1'; do
  grep -Fq "$expected" "$TMP/happy/calls.log" ||
    fail "happy path missing expected call '$expected'"
done
python3 -B "$ROOT/scripts/runtime/tests/verify-smoke-rpc-proto.py" \
  --validate-jsonl "$TMP/happy/rpc-payloads.jsonl" >/dev/null ||
  fail "captured happy-path Connect RPC payloads failed proto verification"

# 3. Mid-journey fork failure still deletes created snapshot on EXIT.
if run_journey_case fail-fork fork; then
  fail "expected fork failure case to fail"
fi
grep -Fq 'cw:snapshot:rm snap-1' "$TMP/fail-fork/calls.log" ||
  fail "EXIT cleanup did not remove snapshot snap-1 after ForkEnvironment failure"

# 4. Mid-journey checkpoint restore failure still deletes checkpoint on EXIT.
if run_journey_case fail-ckpt checkpoint_restore; then
  fail "expected checkpoint restore failure case to fail"
fi
grep -Fq 'cw:checkpoint:rm ckpt-1' "$TMP/fail-ckpt/calls.log" ||
  fail "EXIT cleanup did not remove checkpoint ckpt-1 after RestoreCheckpoint failure"

# 5. Mid-journey volume reattach failure still deletes volume on EXIT.
if run_journey_case fail-vol vol_reattach; then
  fail "expected volume reattach failure case to fail"
fi
grep -Fq 'rpc:codewire.v1.VolumeService/DeleteVolume' "$TMP/fail-vol/calls.log" ||
  fail "EXIT cleanup did not DeleteVolume after reattach failure"

# 6. Mid-journey custom OCI exec failure still deletes OCI sandbox on EXIT.
if run_journey_case fail-oci oci_exec; then
  fail "expected custom OCI exec failure case to fail"
fi
grep -Fq 'cw:rm:--yes oci-1' "$TMP/fail-oci/calls.log" ||
  fail "EXIT cleanup did not remove custom OCI sandbox oci-1 after exec failure"

# 7. Child wait_environment calling die restores primary ENV_ID on EXIT and cleans child resources.
if run_journey_case fail-fork-wait-die fork_wait_die; then
  fail "expected fork wait_environment die case to fail"
fi
grep -Fq 'cw:rm:--yes fork-1' "$TMP/fail-fork-wait-die/calls.log" ||
  fail "EXIT cleanup did not remove child fork-1 after wait_environment die"
grep -Fq 'cw:snapshot:rm snap-1' "$TMP/fail-fork-wait-die/calls.log" ||
  fail "EXIT cleanup did not remove snapshot snap-1 after wait_environment die"
grep -Fq 'exit_env_id:00000000-0000-4000-8000-0000000000aa' "$TMP/fail-fork-wait-die/calls.log" ||
  fail "EXIT cleanup did not restore primary ENV_ID after child wait_environment die"

# 8. Clean live_fork_unavailable + live_checkpoint_unavailable fall back cleanly and verify health + snapshot clone.
run_journey_case live-unavailable live_unavailable ||
  fail "live_unavailable fallback case failed: $(cat "$TMP/live-unavailable/err")"
for expected in \
  'cw:rm:--yes failed-fork-1' \
  'cw:create:--name core-fork-0000000000004000 --snapshot snap-1 --no-file --no-profile --no-network --ttl 1h --yes --output json' \
  'wait_env:clone-1' \
  'exec:clone-1' \
  'cw:rm:--yes clone-1' \
  'cw:snapshot:rm snap-1' \
  'cw:suspend:' \
  'cw:resume:' \
  'cw:checkpoint:ls --env 00000000-0000-4000-8000-0000000000aa --output json' \
  'cw:checkpoint:rm failed-ckpt-1 --env 00000000-0000-4000-8000-0000000000aa'; do
  grep -Fq "$expected" "$TMP/live-unavailable/calls.log" ||
    fail "live_unavailable case missing expected call '$expected'"
done

# 9. 503 error mentioning live_fork_unavailable must still fail hard.
if run_journey_case fail-fork-503-masked fork_503_masked; then
  fail "expected 503-masked fork failure to fail hard"
fi
grep -Fq 'cw:snapshot:rm snap-1' "$TMP/fail-fork-503-masked/calls.log" ||
  fail "EXIT cleanup did not remove snapshot snap-1 after 503-masked fork failure"

# 10. 503 error on checkpoint create must still fail hard.
if run_journey_case fail-ckpt-503 ckpt_503; then
  fail "expected 503 checkpoint create failure to fail hard"
fi

# 11. Clean 412 failed_precondition volumes_require_metal_v2 skips attach/reattach and still runs GetVolume + DeleteVolume.
run_journey_case vol-require-metal-v2 vol_require_metal_v2 ||
  fail "vol_require_metal_v2 case failed: $(cat "$TMP/vol-require-metal-v2/err")"
for expected in \
  'rpc:codewire.v1.VolumeService/CreateVolume' \
  'rpc:codewire.v1.EnvironmentService/CreateEnvironment' \
  'rpc:codewire.v1.VolumeService/GetVolume' \
  'rpc:codewire.v1.VolumeService/DeleteVolume' \
  'rpc:codewire.v1.FileService/StatFile' \
  'cw:create:--name core-oci-0000000000004000 --image ubuntu:24.04'; do
  grep -Fq "$expected" "$TMP/vol-require-metal-v2/calls.log" ||
    fail "vol_require_metal_v2 case missing expected call '$expected'"
done
if grep -Fq 'cw:rm:--yes vol-env-a' "$TMP/vol-require-metal-v2/calls.log" ||
  grep -Fq 'cw:rm:--yes vol-env-b' "$TMP/vol-require-metal-v2/calls.log"; then
  fail "vol_require_metal_v2 case unexpectedly attached volume environments"
fi

# 12. 500 error mentioning volumes_require_metal_v2 must fail closed and delete created volume on EXIT.
if run_journey_case fail-vol-500 vol_500; then
  fail "expected 500 volume create error to fail closed"
fi
grep -Fq 'rpc:codewire.v1.VolumeService/DeleteVolume' "$TMP/fail-vol-500/calls.log" ||
  fail "EXIT cleanup did not DeleteVolume after 500 volume create failure"

# 13. 400 invalid_argument on volume CreateEnvironment must fail closed and delete created volume on EXIT.
if run_journey_case fail-vol-400 vol_400_invalid; then
  fail "expected 400 invalid_argument volume create error to fail closed"
fi
grep -Fq 'rpc:codewire.v1.VolumeService/DeleteVolume' "$TMP/fail-vol-400/calls.log" ||
  fail "EXIT cleanup did not DeleteVolume after 400 invalid_argument volume create failure"

# 14. Volume and custom OCI journeys overlap concurrently with the primary sandbox journey.
bash -euo pipefail -s "$TMP/concurrent-overlap" "$JOURNEY" <<'EOF' || fail "expected primary, volume, and custom-oci journeys to overlap concurrently"
case_dir="$1"
journey="$2"
mkdir -p "$case_dir/tmp"
# shellcheck disable=SC2034
TMPDIR_SMOKE="$case_dir/tmp"
ENV_ID="00000000-0000-4000-8000-0000000000aa"
SMOKE_EXISTING_ENV_ID=""
log() { :; }
die() { printf '%s\n' "$*" >&2; exit 1; }
require_cmd() { :; }
cw_with_timeout() {
  printf '{"id":"%s","org_id":"org-test-1"}\n' "$ENV_ID"
}
# shellcheck disable=SC1090
source "$journey"
wait_all_entered() {
  local name="$1" i
  printf '%s\n' "$TMPDIR_SMOKE" >"$case_dir/entered.$name"
  for (( i = 0; i < 100; i++ )); do
    if [[ -f "$case_dir/entered.primary" && -f "$case_dir/entered.volume" && -f "$case_dir/entered.oci" ]]; then
      return 0
    fi
    sleep 0.02
  done
  die "expected primary, volume, and custom-oci journeys to run concurrently"
}
run_core_lifecycle_snapshot_fork() { wait_all_entered primary; }
run_core_lifecycle_pause_and_checkpoint() { :; }
run_core_lifecycle_file_service() { :; }
run_core_lifecycle_volume() { wait_all_entered volume; }
run_core_lifecycle_custom_oci_boot() { wait_all_entered oci; }
run_core_lifecycle_smoke
p_dir="$(cat "$case_dir/entered.primary")"
v_dir="$(cat "$case_dir/entered.volume")"
o_dir="$(cat "$case_dir/entered.oci")"
[[ "$p_dir" != "$v_dir" && "$p_dir" != "$o_dir" && "$v_dir" != "$o_dir" ]] ||
  die "expected isolated TMPDIR_SMOKE per subshell (got $p_dir, $v_dir, $o_dir)"
EOF

echo 'test-core-lifecycle-journey: OK (14 cases)'
