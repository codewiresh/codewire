#!/usr/bin/env bash
# Hermetic unit and contract tests for scripts/runtime/smoke.sh and its
# thin wrappers (scripts/ci/verify/smoke-prod.sh, scripts/runtime/dev/smoke-dev.sh).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SMOKE="$ROOT/scripts/runtime/smoke.sh"
SMOKE_DEV="$ROOT/scripts/runtime/dev/smoke-dev.sh"
SMOKE_PROD="$ROOT/scripts/ci/verify/smoke-prod.sh"

mkdir -p "$ROOT/.tmp"
TMPDIR_TEST="$(mktemp -d "$ROOT/.tmp/test-unified-smoke.XXXXXX")"
trap 'rm -rf -- "$TMPDIR_TEST"' EXIT

readonly FAKE_API_KEY="cw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
readonly FAKE_EMAIL="smoke-test@example.invalid"

pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# Fake cw + curl harness simulating full sandbox filesystem state, snapshots,
# forks, checkpoints, lifecycle states, policies, volumes, and FileService RPCs.
make_fakes() {
  local bin_dir="$1"
  mkdir -p "$bin_dir"

  cat >"$bin_dir/cw" <<'FAKE_CW'
#!/usr/bin/env bash
set -euo pipefail

STATE="${FAKE_STATE_DIR:?}"
mkdir -p "$STATE/envs" "$STATE/snaps" "$STATE/ckpts" "$STATE/policies"
printf '%s\n' "$*" >>"$STATE/cw-calls.log"
if [[ -n "${FAKE_CW_TAG:-}" ]]; then
  printf '%s:%s\n' "$FAKE_CW_TAG" "$*" >>"$STATE/cw-tagged.log"
fi

args=()
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --server) shift 2 ;;
    --cloud) shift ;;
    *) args+=("$1"); shift ;;
  esac
done

cmd="${args[0]:-}"

lock_seq() {
  local lock="$STATE/.seq.lock"
  while ! mkdir "$lock" 2>/dev/null; do sleep 0.01; done
  local n=1
  [[ -f "$STATE/seq" ]] && n=$(( $(cat "$STATE/seq") + 1 ))
  printf '%s\n' "$n" >"$STATE/seq"
  rmdir "$lock"
  printf '%s' "$n"
}

case "$cmd" in
  whoami)
    printf '{"id":"user-1","email":"%s"}\n' "${FAKE_WHOAMI_EMAIL:-smoke-test@example.invalid}"
    ;;
  create)
    name="" image="" snap="" policy="open"
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
        --image) image="${args[$((i+1))]}"; i=$((i+2)) ;;
        --snapshot) snap="${args[$((i+1))]}"; i=$((i+2)) ;;
        --policy) policy="${args[$((i+1))]}"; i=$((i+2)) ;;
        *) i=$((i+1)) ;;
      esac
    done
    if [[ "$image" == invalid://* ]]; then
      printf 'ERROR: invalid OCI image reference: %s\n' "$image" >&2
      exit 1
    fi
    if [[ -n "$snap" ]]; then
      if [[ ! -d "$STATE/snaps/$snap" ]]; then
        printf 'ERROR: snapshot not found: %s\n' "$snap" >&2
        exit 1
      fi
      snap_img="$(cat "$STATE/snaps/$snap/image" 2>/dev/null || true)"
      if [[ -n "$image" && -n "$snap_img" && "$image" != "$snap_img" ]]; then
        if [[ "${FAKE_ALLOW_MISMATCH_IMAGE:-0}" != "1" ]]; then
          printf 'ERROR: snapshot %s is pinned to image %s; explicit --image %s is incompatible\n' "$snap" "$snap_img" "$image" >&2
          exit 1
        fi
      fi
      [[ -n "$image" ]] || image="$snap_img"
    fi
    n="$(lock_seq)"
    eid="env-$n"
    mkdir -p "$STATE/envs/$eid/fs"
    printf 'running\n' >"$STATE/envs/$eid/state"
    printf '%s\n' "$image" >"$STATE/envs/$eid/image"
    printf '%s\n' "$policy" >"$STATE/envs/$eid/policy"
    printf '%s\n' "$name" >"$STATE/envs/$eid/name"
    if [[ -n "$snap" && -d "$STATE/snaps/$snap/fs" ]]; then
      cp -a "$STATE/snaps/$snap/fs/." "$STATE/envs/$eid/fs/"
    fi
    printf '{"id":"%s","name":"%s","state":"running","org_id":"org-smoke"}\n' "$eid" "$name"
    ;;
  info)
    target="${args[1]:-}"
    st="$(cat "$STATE/envs/$target/state" 2>/dev/null || echo running)"
    if [[ "$st" == "suspended" ]]; then
      printf '{"id":"%s","state":"running","suspended_at":"2026-12-28T00:00:00Z","org_id":"org-smoke"}\n' "$target"
    else
      printf '{"id":"%s","state":"%s","suspended_at":null,"org_id":"org-smoke"}\n' "$target" "$st"
    fi
    ;;
  suspend)
    printf 'suspended\n' >"$STATE/envs/${args[1]}/state"
    ;;
  resume)
    printf 'running\n' >"$STATE/envs/${args[1]}/state"
    ;;
  stop)
    printf 'stopped\n' >"$STATE/envs/${args[1]}/state"
    ;;
  start)
    printf 'running\n' >"$STATE/envs/${args[1]}/state"
    ;;
  hibernate)
    if [[ "${FAKE_HIBERNATE_UNAVAILABLE:-0}" == "1" ]]; then
      printf 'ERROR: hibernate_unavailable: hibernation is not supported on this runtime\n' >&2
      exit 1
    fi
    printf 'stopped\n' >"$STATE/envs/${args[1]}/state"
    ;;
  fork)
    src="${args[1]:-}"
    name=""
    i=2
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
        *) i=$((i+1)) ;;
      esac
    done
    if [[ "${FAKE_FORK_503:-0}" == "1" ]]; then
      printf 'ERROR: HTTP 503 Service Unavailable\n' >&2
      exit 1
    fi
    if [[ "${FAKE_FORK_UNAVAILABLE:-0}" == "1" ]]; then
      printf 'ERROR: live_fork_unavailable: this deployment does not offer hosted live forks\n' >&2
      exit 1
    fi
    n="$(lock_seq)"
    fid="env-$n"
    mkdir -p "$STATE/envs/$fid/fs"
    cp -a "$STATE/envs/$src/fs/." "$STATE/envs/$fid/fs/"
    printf 'running\n' >"$STATE/envs/$fid/state"
    printf '%s\n' "$name" >"$STATE/envs/$fid/name"
    printf '{"id":"%s","name":"%s","source_environment_id":"%s","state":"running"}\n' "$fid" "$name" "$src"
    ;;
  snapshot)
    sub="${args[1]:-}"
    case "$sub" in
      create)
        src="${args[2]:-}"
        name=""
        i=3
        while [[ $i -lt ${#args[@]} ]]; do
          case "${args[$i]}" in
            --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
            *) i=$((i+1)) ;;
          esac
        done
        n="$(lock_seq)"
        sid="snap-$n"
        mkdir -p "$STATE/snaps/$sid/fs"
        cp -a "$STATE/envs/$src/fs/." "$STATE/snaps/$sid/fs/"
        cp -f "$STATE/envs/$src/image" "$STATE/snaps/$sid/image" 2>/dev/null || true
        printf '%s\n' "$name" >"$STATE/snaps/$sid/name"
        printf '%s\n' "$src" >"$STATE/snaps/$sid/source"
        printf '{"id":"%s","name":"%s","source_environment_id":"%s","state":"ready"}\n' "$sid" "$name" "$src"
        ;;
      ls)
        printf '['
        first=1
        for d in "$STATE/snaps"/*; do
          [[ -d "$d" ]] || continue
          [[ -f "$d/deleted" ]] && continue
          sid="$(basename "$d")"
          sname="$(cat "$d/name" 2>/dev/null || true)"
          ssrc="$(cat "$d/source" 2>/dev/null || true)"
          [[ "$first" == 1 ]] || printf ','
          first=0
          printf '{"id":"%s","name":"%s","source_environment_id":"%s","state":"ready"}' "$sid" "$sname" "$ssrc"
        done
        printf ']\n'
        ;;
      rm)
        sid="${args[2]:-}"
        touch "$STATE/snaps/$sid/deleted"
        printf '%s\n' "$sid" >>"$STATE/deleted-snaps.log"
        ;;
    esac
    ;;
  checkpoint)
    sub="${args[1]:-}"
    case "$sub" in
      create)
        src="${args[2]:-}"
        name=""
        i=3
        while [[ $i -lt ${#args[@]} ]]; do
          case "${args[$i]}" in
            --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
            *) i=$((i+1)) ;;
          esac
        done
        if [[ "${FAKE_CKPT_503:-0}" == "1" ]]; then
          printf 'ERROR: HTTP 503 Service Unavailable\n' >&2
          exit 1
        fi
        if [[ "${FAKE_CKPT_UNAVAILABLE:-0}" == "1" ]]; then
          printf 'ERROR: live_checkpoint_unavailable: the runtime could not capture a live memory checkpoint\n' >&2
          exit 1
        fi
        n="$(lock_seq)"
        cid="ckpt-$n"
        mkdir -p "$STATE/ckpts/$cid/fs"
        cp -a "$STATE/envs/$src/fs/." "$STATE/ckpts/$cid/fs/"
        printf '%s\n' "$name" >"$STATE/ckpts/$cid/name"
        printf '%s\n' "$src" >"$STATE/ckpts/$cid/source"
        printf '{"id":"%s","name":"%s","source_environment_id":"%s"}\n' "$cid" "$name" "$src"
        ;;
      ls)
        printf '['
        first=1
        for d in "$STATE/ckpts"/*; do
          [[ -d "$d" ]] || continue
          [[ -f "$d/deleted" ]] && continue
          cid="$(basename "$d")"
          cname="$(cat "$d/name" 2>/dev/null || true)"
          [[ "$first" == 1 ]] || printf ','
          first=0
          printf '{"id":"%s","name":"%s"}' "$cid" "$cname"
        done
        printf ']\n'
        ;;
      restore)
        cid="${args[2]:-}"
        target=""
        i=3
        while [[ $i -lt ${#args[@]} ]]; do
          case "${args[$i]}" in
            --env) target="${args[$((i+1))]}"; i=$((i+2)) ;;
            *) i=$((i+1)) ;;
          esac
        done
        rm -rf "$STATE/envs/$target/fs"
        mkdir -p "$STATE/envs/$target/fs"
        cp -a "$STATE/ckpts/$cid/fs/." "$STATE/envs/$target/fs/"
        printf '{"restored":true}\n'
        ;;
      rm)
        cid="${args[2]:-}"
        touch "$STATE/ckpts/$cid/deleted"
        ;;
    esac
    ;;
  policy)
    sub="${args[1]:-}"
    case "$sub" in
      create)
        pname="${args[2]:-}"
        allow=""
        i=3
        while [[ $i -lt ${#args[@]} ]]; do
          case "${args[$i]}" in
            --allow) allow="${args[$((i+1))]}"; i=$((i+2)) ;;
            *) i=$((i+1)) ;;
          esac
        done
        printf '%s\n' "$allow" >"$STATE/policies/$pname"
        printf '{"name":"%s","allow":"%s"}\n' "$pname" "$allow"
        ;;
      log)
        target="${args[2]:-}"
        if [[ -f "$STATE/envs/$target/refusals.json" ]]; then
          cat "$STATE/envs/$target/refusals.json"
        else
          printf '[]\n'
        fi
        ;;
      delete)
        pname="${args[2]:-}"
        rm -f "$STATE/policies/$pname"
        printf '%s\n' "$pname" >>"$STATE/deleted-policies.log"
        ;;
    esac
    ;;
  cp)
    src="${args[1]:-}"
    dst="${args[2]:-}"
    if [[ "$dst" == *:* ]]; then
      eid="${dst%%:*}"
      rpath="${dst#*:}"
      mkdir -p "$STATE/envs/$eid/fs$(dirname "$rpath")"
      cp -f "$src" "$STATE/envs/$eid/fs$rpath"
    else
      eid="${src%%:*}"
      rpath="${src#*:}"
      cp -f "$STATE/envs/$eid/fs$rpath" "$dst"
    fi
    ;;
  exec|run)
    target=""
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --in) target="${args[$((i+1))]}"; i=$((i+2)) ;;
        --) i=$((i+1)); break ;;
        *) i=$((i+1)) ;;
      esac
    done
    # Rewrite rootfs marker/volume paths inside the guest script to this fake env's fs root.
    fs_root="$STATE/envs/$target/fs"
    mkdir -p "$fs_root/workspace" "$fs_root/home/codewire" "$fs_root/etc" "$fs_root/opt/cw-smoke" \
      "$fs_root/root" "$fs_root/newdir" "$fs_root/usr/local/bin" "$fs_root/mnt/smoke-vol"
    if [[ -n "$(cat "$STATE/vol-shared-dir" 2>/dev/null || true)" ]]; then
      vdir="$(cat "$STATE/vol-shared-dir")"
      rm -rf "$fs_root/mnt/smoke-vol"
      ln -s "$vdir" "$fs_root/mnt/smoke-vol"
    fi
    script_arg="${args[$((i+2))]:-}"
    if [[ "$script_arg" == *"curl -fsS"* ]]; then
      pol="$(cat "$STATE/envs/$target/policy" 2>/dev/null || echo open)"
      host="$(sed -n 's|.*https://\([^/]*\)/.*|\1|p' <<<"$script_arg")"
      if [[ "$pol" == "open" ]]; then
        exit 0
      elif [[ "$pol" == "locked" ]]; then
        printf '[{"host":"%s","action":"refused"}]\n' "$host" >"$STATE/envs/$target/refusals.json"
        exit 7
      else
        allowed="$(cat "$STATE/policies/$pol" 2>/dev/null || true)"
        if [[ "$host" == "$allowed" ]]; then
          exit 0
        fi
        printf '[{"host":"%s","action":"refused"}]\n' "$host" >"$STATE/envs/$target/refusals.json"
        exit 7
      fi
    fi
    if [[ "${args[$i]:-}" == "sh" && "${args[$((i+1))]:-}" == "-lc" ]]; then
      rewritten="$script_arg"
      rewritten="${rewritten//\/workspace/${fs_root}\/workspace}"
      rewritten="${rewritten//\/home\/codewire/${fs_root}\/home\/codewire}"
      rewritten="${rewritten//\/etc\/cw-smoke-marker/${fs_root}\/etc\/cw-smoke-marker}"
      rewritten="${rewritten//\/opt\/cw-smoke/${fs_root}\/opt\/cw-smoke}"
      rewritten="${rewritten//\/root\/.cw-smoke-marker/${fs_root}\/root\/.cw-smoke-marker}"
      rewritten="${rewritten//\/newdir/${fs_root}\/newdir}"
      rewritten="${rewritten//\/usr\/local\/bin\/cw-smoke-marker/${fs_root}\/usr\/local\/bin\/cw-smoke-marker}"
      rewritten="${rewritten//\/mnt\/smoke-vol/${fs_root}\/mnt\/smoke-vol}"
      sh -lc "$rewritten"
    else
      "${args[@]:$i}"
    fi
    ;;
  rm)
    target="${args[1]:-}"
    printf '%s\n' "$target" >>"$STATE/deleted-envs.log"
    touch "$STATE/envs/$target/deleted" 2>/dev/null || true
    ;;
  env)
    sub="${args[1]:-}"
    sub2="${args[2]:-}"
    target="${args[3]:-}"
    if [[ "$sub" == "daemon" && "$sub2" == "logs" ]]; then
      if [[ "${FAKE_EMPTY_DAEMON_LOGS:-0}" == "1" ]]; then
        exit 0
      fi
      printf '2026-12-29T00:00:00Z guest-daemon: ready (%s)\n' "$target"
    else
      printf 'unexpected fake cw env subcommand: %s %s\n' "$sub" "$sub2" >&2
      exit 91
    fi
    ;;
  doctor)
    printf '{"ok":true}\n'
    ;;
  *)
    printf 'unexpected fake cw subcommand: %s\n' "$cmd" >&2
    exit 91
    ;;
esac
FAKE_CW
  chmod +x "$bin_dir/cw"

  # Fake curl for Connect RPC (VolumeService, EnvironmentService, FileService).
  cat >"$bin_dir/curl" <<'FAKE_CURL'
#!/usr/bin/env bash
set -euo pipefail

STATE="${FAKE_STATE_DIR:?}"
mkdir -p "$STATE/vols"
out_file="" data_file="" url="" write_out=""
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --output|-o) out_file="$2"; shift 2 ;;
    --data-binary) data_file="${2#@}"; shift 2 ;;
    --write-out|-w) write_out="$2"; shift 2 ;;
    --config|--connect-timeout|--max-time|-X|-H) shift 2 ;;
    --disable|--silent|--show-error|-s|-S|-fsS|-sS) shift ;;
    http://*|https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done

# Consume stdin config if present so piped printf never SIGPIPEs.
if [[ ! -t 0 ]]; then cat >/dev/null || true; fi

emit() {
  local code="$1" body="$2"
  if [[ -n "$out_file" ]]; then
    printf '%s\n' "$body" >"$out_file"
  else
    printf '%s\n' "$body"
  fi
  if [[ "$write_out" == '%{http_code}' ]]; then
    printf '%s' "$code"
  fi
}

case "$url" in
  */codewire.v1.VolumeService/CreateVolume)
    vname="$(jq -r '.name' "$data_file")"
    vid="vol-1"
    mkdir -p "$STATE/vols/$vid/data"
    printf '%s\n' "$STATE/vols/$vid/data" >"$STATE/vol-shared-dir"
    emit 200 "{\"volume\":{\"id\":\"$vid\",\"name\":\"$vname\",\"state\":\"VOLUME_STATE_AVAILABLE\"}}"
    ;;
  */codewire.v1.VolumeService/GetVolume)
    vid="$(jq -r '.volumeId' "$data_file")"
    emit 200 "{\"volume\":{\"id\":\"$vid\",\"state\":\"VOLUME_STATE_AVAILABLE\"}}"
    ;;
  */codewire.v1.VolumeService/DeleteVolume)
    vid="$(jq -r '.volumeId' "$data_file")"
    printf '%s\n' "$vid" >>"$STATE/deleted-vols.log"
    emit 200 '{}'
    ;;
  */codewire.v1.EnvironmentService/CreateEnvironment)
    if [[ "${FAKE_VOLUME_GATE_STANDARD:-0}" == "1" && "$url" == *"standard.example"* ]]; then
      emit 400 '{"code":"failed_precondition","message":"volumes_require_metal_v2: persistent volumes require the metal-v2 runtime"}'
    else
      ename="$(jq -r '.name' "$data_file")"
      eid="env-vol-${ename}"
      mkdir -p "$STATE/envs/$eid/fs"
      printf 'running\n' >"$STATE/envs/$eid/state"
      emit 200 "{\"environment\":{\"id\":\"$eid\",\"name\":\"$ename\",\"state\":\"running\"}}"
    fi
    ;;
  */codewire.v1.FileService/StatFile)
    eid="$(jq -r '.environmentId' "$data_file")"
    fpath="$(jq -r '.path' "$data_file")"
    fbase="$(basename "$fpath")"
    fsize="$(wc -c <"$STATE/envs/$eid/fs$fpath" | tr -d '[:space:]')"
    emit 200 "{\"entry\":{\"name\":\"$fbase\",\"size\":$fsize,\"isDir\":false}}"
    ;;
  */codewire.v1.FileService/ListFiles)
    eid="$(jq -r '.environmentId' "$data_file")"
    entries="["
    first=1
    for f in "$STATE/envs/$eid/fs/workspace"/.* "$STATE/envs/$eid/fs/workspace"/*; do
      [[ -f "$f" ]] || continue
      [[ "$first" == 1 ]] || entries+=","
      first=0
      entries+="{\"name\":\"$(basename "$f")\"}"
    done
    entries+="]"
    emit 200 "{\"entries\":$entries}"
    ;;
  *)
    emit 404 '{"code":"not_found"}'
    ;;
esac
FAKE_CURL
  chmod +x "$bin_dir/curl"
}

FAKE_BIN="$TMPDIR_TEST/bin"
make_fakes "$FAKE_BIN"
cp "$FAKE_BIN/cw" "$FAKE_BIN/cw-n1"
chmod +x "$FAKE_BIN/cw-n1"

# --- Test 1: Safety guards (set -x, prod mutation guard, non-dev guard, wrong whoami) ---
if bash -x "$SMOKE" --help >/dev/null 2>&1; then
  fail "smoke.sh allowed set -x"
fi
pass "set -x refused"

if "$SMOKE" --env prod --phase snapshot-continuity >"$TMPDIR_TEST/t1.out" 2>&1; then
  fail "prod mutating phase ran without --allow-prod-mutation"
fi
grep -qF -- '--allow-prod-mutation' "$TMPDIR_TEST/t1.out" || fail "missing --allow-prod-mutation error"
pass "prod mutation guard enforced"

if "$SMOKE" --env dev --server https://codewire.sh --dry-run >"$TMPDIR_TEST/t2.out" 2>&1; then
  fail "dev accepted non-dev server without --allow-non-dev"
fi
grep -qF -- '--allow-non-dev' "$TMPDIR_TEST/t2.out" || fail "missing --allow-non-dev error"
pass "dev non-dev server guard enforced"

STATE_WHOAMI="$TMPDIR_TEST/state-whoami"
mkdir -p "$STATE_WHOAMI"
if FAKE_STATE_DIR="$STATE_WHOAMI" FAKE_WHOAMI_EMAIL="wrong@example.invalid" \
   CODEWIRE_DEV_SMOKE_API_KEY="$FAKE_API_KEY" EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="$FAKE_EMAIL" \
   PATH="$FAKE_BIN:$PATH" \
   "$SMOKE" --env dev --phase negative --cw-bin "$FAKE_BIN/cw" >"$TMPDIR_TEST/t3.out" 2>&1; then
  fail "wrong whoami email accepted"
fi
grep -qF 'EXPECTED_CODEWIRE_SMOKE_USER_EMAIL' "$TMPDIR_TEST/t3.out" || fail "wrong whoami error missing"
! grep -qF "$FAKE_API_KEY" "$TMPDIR_TEST/t3.out" || fail "API key leaked in output"
pass "wrong whoami email rejected without secret leak"

# --- Test 2: Dry-run matrix and wrapper delegation ---
dry_out="$("$SMOKE" --env dev --runtime both --parallel --dry-run)"
grep -qF 'runtime=standard phase=snapshot-continuity' <<<"$dry_out" || fail "dry-run missing standard snapshot-continuity"
grep -qF 'runtime=metal-v2 phase=metal-v2-parity' <<<"$dry_out" || fail "dry-run missing metal-v2-parity"
! grep -qF 'runtime=standard phase=metal-v2-parity' <<<"$dry_out" || fail "standard should not schedule metal-v2-parity"
pass "dry-run matrix planning"

dev_wrap_out="$("$SMOKE_DEV" --runtime both --dry-run)"
grep -qF 'env=dev runtime=both' <<<"$dev_wrap_out" || fail "smoke-dev.sh did not delegate unified flags"
pass "smoke-dev.sh unified wrapper delegation"

prod_wrap_out="$("$SMOKE_PROD" --skip-kube --dry-run)"
grep -qF 'env=prod runtime=standard' <<<"$prod_wrap_out" || fail "smoke-prod.sh did not delegate to smoke.sh"
pass "smoke-prod.sh wrapper delegation"

# --- Test 3: Full parallel run across --runtime both with all phases + N-1 CLI + canary refresh ---
STATE_FULL="$TMPDIR_TEST/state-full"
mkdir -p "$STATE_FULL"
SUMMARY_FULL="$TMPDIR_TEST/summary-full.json"

FAKE_STATE_DIR="$STATE_FULL" \
FAKE_WHOAMI_EMAIL="$FAKE_EMAIL" \
FAKE_VOLUME_GATE_STANDARD=1 \
CODEWIRE_DEV_SMOKE_API_KEY="$FAKE_API_KEY" \
EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="$FAKE_EMAIL" \
PATH="$FAKE_BIN:$PATH" \
  "$SMOKE" \
  --env dev \
  --runtime both \
  --parallel \
  --max-parallel 4 \
  --allow-non-dev \
  --standard-server https://standard.example.invalid \
  --metal-v2-server https://metal-v2.example.invalid \
  --cw-bin "$FAKE_BIN/cw" \
  --n1-cw-bin "$FAKE_BIN/cw-n1" \
  --profile platform:smoke \
  --refresh-canary \
  --poll-seconds 1 \
  --summary-json "$SUMMARY_FULL" >"$TMPDIR_TEST/full.out" 2>&1 ||
  fail "full parallel both-runtime smoke failed: $(cat "$TMPDIR_TEST/full.out")"

jq -e '.suite == "unified-runtime-smoke" and .status == "passed" and .parallel == true and (.results | length) == 21' \
  "$SUMMARY_FULL" >/dev/null || fail "unexpected summary JSON: $(cat "$SUMMARY_FULL")"
jq -e 'all(.results[]; .status == "passed")' "$SUMMARY_FULL" >/dev/null ||
  fail "not all phases passed: $(cat "$SUMMARY_FULL")"

# Verify standing canary snapshots were created and NOT deleted during cleanup.
canary_std="$(grep -rl '^smoke-canary-dev-standard$' "$STATE_FULL/snaps" | head -n 1 || true)"
[[ -n "$canary_std" ]] || fail "standing canary snapshot for standard not created"
[[ ! -f "$(dirname "$canary_std")/deleted" ]] || fail "standing canary snapshot was deleted by scratch cleanup"
pass "full parallel --runtime both suite + standing canary persistence"

# Second run verifies existing standing canary snapshot restore works without --refresh-canary.
FAKE_STATE_DIR="$STATE_FULL" \
FAKE_WHOAMI_EMAIL="$FAKE_EMAIL" \
CODEWIRE_DEV_SMOKE_API_KEY="$FAKE_API_KEY" \
EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="$FAKE_EMAIL" \
PATH="$FAKE_BIN:$PATH" \
  "$SMOKE" \
  --env dev \
  --runtime standard \
  --phase snapshot-continuity \
  --cw-bin "$FAKE_BIN/cw" \
  --poll-seconds 1 >"$TMPDIR_TEST/canary-verify.out" 2>&1 ||
  fail "standing canary verify failed: $(cat "$TMPDIR_TEST/canary-verify.out")"
grep -qF 'standing canary snapshot smoke-canary-dev-standard verified' "$TMPDIR_TEST/canary-verify.out" ||
  fail "standing canary verification log missing: $(cat "$TMPDIR_TEST/canary-verify.out")"
pass "standing N-1 canary snapshot restore verified"

# --- Test 4: Clean fallbacks (live_fork_unavailable, live_checkpoint_unavailable, hibernate_unavailable) ---
STATE_FALLBACK="$TMPDIR_TEST/state-fallback"
mkdir -p "$STATE_FALLBACK"
FAKE_STATE_DIR="$STATE_FALLBACK" \
FAKE_WHOAMI_EMAIL="$FAKE_EMAIL" \
FAKE_FORK_UNAVAILABLE=1 \
FAKE_CKPT_UNAVAILABLE=1 \
FAKE_HIBERNATE_UNAVAILABLE=1 \
CODEWIRE_DEV_SMOKE_API_KEY="$FAKE_API_KEY" \
EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="$FAKE_EMAIL" \
PATH="$FAKE_BIN:$PATH" \
  "$SMOKE" \
  --env dev \
  --phase fork,checkpoint,lifecycle \
  --cw-bin "$FAKE_BIN/cw" \
  --poll-seconds 1 >"$TMPDIR_TEST/fallback.out" 2>&1 ||
  fail "clean unavailability fallbacks failed: $(cat "$TMPDIR_TEST/fallback.out")"
grep -qF 'snapshot-clone fallback passed' "$TMPDIR_TEST/fallback.out" || fail "fork fallback missing"
pass "clean unavailability fallbacks (fork, checkpoint, hibernate)"

# --- Test 5: Fatal 503 on fork and checkpoint must NOT soft-skip ---
STATE_503="$TMPDIR_TEST/state-503"
mkdir -p "$STATE_503"
if FAKE_STATE_DIR="$STATE_503" FAKE_WHOAMI_EMAIL="$FAKE_EMAIL" FAKE_FORK_503=1 \
   CODEWIRE_DEV_SMOKE_API_KEY="$FAKE_API_KEY" EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="$FAKE_EMAIL" \
   PATH="$FAKE_BIN:$PATH" \
   "$SMOKE" --env dev --phase fork --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 >/dev/null 2>&1; then
  fail "fork soft-skipped on HTTP 503"
fi
if FAKE_STATE_DIR="$STATE_503" FAKE_WHOAMI_EMAIL="$FAKE_EMAIL" FAKE_CKPT_503=1 \
   CODEWIRE_DEV_SMOKE_API_KEY="$FAKE_API_KEY" EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="$FAKE_EMAIL" \
   PATH="$FAKE_BIN:$PATH" \
   "$SMOKE" --env dev --phase checkpoint --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 >/dev/null 2>&1; then
  fail "checkpoint soft-skipped on HTTP 503"
fi
pass "fatal 503 errors rejected on fork and checkpoint"

# --- Test 6: Explicit n1-cli-skew without --n1-cw-bin fails fast ---
if CODEWIRE_DEV_SMOKE_API_KEY="$FAKE_API_KEY" \
   "$SMOKE" --env dev --phase n1-cli-skew --cw-bin "$FAKE_BIN/cw" >"$TMPDIR_TEST/n1-missing.out" 2>&1; then
  fail "explicit n1-cli-skew succeeded without --n1-cw-bin"
fi
grep -qF -- '--n1-cw-bin' "$TMPDIR_TEST/n1-missing.out" || fail "missing --n1-cw-bin guidance"
pass "explicit n1-cli-skew requires --n1-cw-bin"

# --- Test 7: Empty cw env daemon logs fails closed in metal-v2-parity ---
STATE_EMPTY_LOGS="$TMPDIR_TEST/state-empty-logs"
mkdir -p "$STATE_EMPTY_LOGS"
if FAKE_STATE_DIR="$STATE_EMPTY_LOGS" FAKE_WHOAMI_EMAIL="$FAKE_EMAIL" FAKE_EMPTY_DAEMON_LOGS=1 \
   CODEWIRE_DEV_SMOKE_API_KEY="$FAKE_API_KEY" EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="$FAKE_EMAIL" \
   PATH="$FAKE_BIN:$PATH" \
   "$SMOKE" --env dev --runtime metal-v2 --phase metal-v2-parity --skip-profile --skip-golden-restore \
   --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 >"$TMPDIR_TEST/empty-logs.out" 2>&1; then
  fail "metal-v2-parity accepted empty cw env daemon logs"
fi
grep -qF 'class=logs_empty' "$TMPDIR_TEST/empty-logs.out" || fail "missing logs_empty failure class: $(cat "$TMPDIR_TEST/empty-logs.out")"
pass "empty cw env daemon logs fails closed in metal-v2-parity"

printf 'test-unified-smoke: ALL PASS\n'
