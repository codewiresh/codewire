#!/usr/bin/env bash
# Hermetic unit and rehearsal contract tests for
# scripts/runtime/dev/check-pod-continuity.sh (#6095):
#   1. Reads a standing --org-secrets continuity Sandbox's Pod incarnation
#      (pod_uid, generation, bound_at) through cw without leaking identifiers or
#      the API key.
#   2. Reports `held` (exit 0) when unchanged across a delivery, and fails
#      (exit 1) with `replaced cause=pod|generation|rebind` when changed.
#   3. Fails closed (`unavailable`) when the Sandbox lacks --org-secrets or is
#      not running, and `missing` when absent or stopped.
#   4. End-to-end rehearsal contract: feeds the actual stdout line emitted by
#      check-pod-continuity.sh (both held and replaced) into
#      verify-release-tag-receipt.sh to prove acceptance on `held` and refusal
#      (`dev-pod-replaced`) on `replaced`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ENSURE="$ROOT/scripts/runtime/dev/ensure-continuity-sandbox.sh"
CHECK="$ROOT/scripts/runtime/dev/check-pod-continuity.sh"
RECEIPT="$ROOT/scripts/ci/receipts/verify-release-tag-receipt.sh"

mkdir -p "$ROOT/.tmp"
TEST_TMP="$(mktemp -d "$ROOT/.tmp/check-pod-continuity-tests.XXXXXX")"
trap 'rm -rf -- "$TEST_TMP"' EXIT

readonly API_KEY="cw_dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
readonly NAME=continuity-walk
readonly ENV_ID="00000000-0000-4000-8000-000000000003"
readonly POD_UID_1="11111111-1111-4111-8111-111111111111"
readonly POD_UID_2="22222222-2222-4222-8222-222222222222"
readonly BOUND_1="2026-12-01T10:00:00Z"
readonly BOUND_2="2026-12-01T10:05:00Z"

fail() { printf 'check-pod-continuity tests: %s\n' "$*" >&2; exit 1; }

mkdir "$TEST_TMP/bin"
cat >"$TEST_TMP/bin/cw" <<'FAKE_CW'
#!/usr/bin/env python3
import json, os, sys
state = os.environ["FAKE_STATE"]
args = sys.argv[1:]
with open(os.path.join(state, "calls"), "a") as log:
    log.write(" ".join(args) + "\n")
if os.environ.get("CODEWIRE_API_KEY", "")[:3] != "cw_" or os.environ.get("CODEWIRE_DEV_SMOKE_API_KEY"):
    sys.exit(90)
def load(name):
    with open(os.path.join(state, name)) as f:
        return json.load(f)
def save(name, value):
    with open(os.path.join(state, name), "w") as f:
        json.dump(value, f)
if args[:2] == ["--cloud", "ls"]:
    listed = load("sandboxes.json")
    if isinstance(listed, list):
        listed = [{k: s[k] for k in ("id", "name", "state", "type")} for s in listed]
    print(json.dumps(listed))
elif args[:2] == ["--cloud", "info"]:
    found = [s for s in load("sandboxes.json") if s["name"] == args[2]]
    if len(found) != 1:
        sys.exit(1)
    print(json.dumps(found[0]))
elif args[:2] == ["--cloud", "create"]:
    sandboxes = load("sandboxes.json")
    env = {
        "id": "00000000-0000-4000-8000-000000000003",
        "type": "sandbox",
        "name": args[args.index("--name") + 1],
        "state": "running",
        "idle_stop_seconds": 0,
        "ttl_seconds": None,
        "source_selection": {"secrets": {"organization": "--org-secrets" in args}},
    }
    sandboxes.append(env)
    save("sandboxes.json", sandboxes)
    print(json.dumps(env))
elif args[:3] == ["--cloud", "runtime", "info"]:
    rt_path = os.path.join(state, "runtime.json")
    if not os.path.exists(rt_path):
        sys.exit(1)
    print(json.dumps(load("runtime.json")))
else:
    sys.exit(91)
FAKE_CW
chmod +x "$TEST_TMP/bin/cw"

reset_state() { # SANDBOXES RUNTIME_JSON
  rm -rf "$TEST_TMP/state"
  mkdir "$TEST_TMP/state"
  printf '%s' "$1" >"$TEST_TMP/state/sandboxes.json"
  if [[ -n "${2:-}" ]]; then
    printf '%s' "$2" >"$TEST_TMP/state/runtime.json"
  fi
  : >"$TEST_TMP/state/calls"
}

run_dev_env() { # CMD [ARGS...]
  env -i PATH="/usr/bin:/bin" TMPDIR="$TEST_TMP" FAKE_STATE="$TEST_TMP/state" \
    CW_BIN="$TEST_TMP/bin/cw" CODEWIRE_SERVER_URL=https://codewire-dev.sh \
    CODEWIRE_DEV_SMOKE_API_KEY="$API_KEY" "$@"
}

runtime_doc() { # POD_UID GEN BOUND_AT
  jq -cn --arg id "$ENV_ID" --arg pod "$1" --arg gen "$2" --arg bound "$3" \
    '{incarnation: {environmentId: $id, podUid: $pod, environmentGeneration: $gen, bindingBoundAt: $bound}}'
}

# 1. Create the standing --org-secrets Sandbox via ensure-continuity-sandbox.sh,
#    then rehearse a delivery that keeps its Pod -> held (exit 0).
reset_state '[]' "$(runtime_doc "$POD_UID_1" 1 "$BOUND_1")"
out="$(run_dev_env "$ENSURE" "$NAME")" || fail "ensure failed: $out"
[[ "$out" == '[pod-continuity] ensure created' ]] || fail "unexpected ensure output: $out"

held_line="$(run_dev_env "$CHECK" rehearse "$NAME" -- true)" \
  || fail "held delivery rehearsal failed: $held_line"
[[ "$held_line" == '[dev-acceptance] pod-continuity held' ]] \
  || fail "expected held line, got: $held_line"

# No secret, Sandbox name, or Pod UID may leak to output or cw argv.
for secret in "$API_KEY" "$POD_UID_1" "$ENV_ID"; do
  if grep -qF "$secret" <<<"$held_line"; then
    fail "identifier/secret leaked in rehearse output: $held_line"
  fi
done
! grep -qF "$API_KEY" "$TEST_TMP/state/calls" || fail 'API key reached cw argv'

# 2. Rehearse a delivery that replaces the Pod UID -> replaced cause=pod (exit 1).
mutate_pod="$TEST_TMP/mutate-pod.sh"
cat >"$mutate_pod" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s' '$(runtime_doc "$POD_UID_2" 1 "$BOUND_1")' >"\$FAKE_STATE/runtime.json"
EOF
chmod +x "$mutate_pod"

if pod_line="$(run_dev_env "$CHECK" rehearse "$NAME" -- "$mutate_pod" 2>&1)"; then
  fail "pod-uid replacement rehearsal unexpectedly succeeded: $pod_line"
fi
[[ "$pod_line" == '[dev-acceptance] pod-continuity replaced cause=pod' ]] \
  || fail "expected replaced cause=pod, got: $pod_line"

# 3. Rehearse a bootstrap-input change that bumps generation -> replaced cause=generation (exit 1).
reset_state '[]' "$(runtime_doc "$POD_UID_1" 1 "$BOUND_1")"
run_dev_env "$ENSURE" "$NAME" >/dev/null
mutate_gen="$TEST_TMP/mutate-gen.sh"
cat >"$mutate_gen" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s' '$(runtime_doc "$POD_UID_2" 2 "$BOUND_2")' >"\$FAKE_STATE/runtime.json"
EOF
chmod +x "$mutate_gen"

if gen_line="$(run_dev_env "$CHECK" rehearse "$NAME" -- "$mutate_gen" 2>&1)"; then
  fail "generation replacement rehearsal unexpectedly succeeded: $gen_line"
fi
[[ "$gen_line" == '[dev-acceptance] pod-continuity replaced cause=generation' ]] \
  || fail "expected replaced cause=generation, got: $gen_line"

# 4. Rehearse a rebind (same generation, new bound_at) -> replaced cause=rebind (exit 1).
reset_state '[]' "$(runtime_doc "$POD_UID_1" 1 "$BOUND_1")"
run_dev_env "$ENSURE" "$NAME" >/dev/null
mutate_rebind="$TEST_TMP/mutate-rebind.sh"
cat >"$mutate_rebind" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s' '$(runtime_doc "$POD_UID_2" 1 "$BOUND_2")' >"\$FAKE_STATE/runtime.json"
EOF
chmod +x "$mutate_rebind"

if rebind_line="$(run_dev_env "$CHECK" rehearse "$NAME" -- "$mutate_rebind" 2>&1)"; then
  fail "rebind rehearsal unexpectedly succeeded: $rebind_line"
fi
[[ "$rebind_line" == '[dev-acceptance] pod-continuity replaced cause=rebind' ]] \
  || fail "expected replaced cause=rebind, got: $rebind_line"

# 5. Unprojected Sandbox (organization: false) fails closed as unavailable,
#    never claiming held.
unprojected='[{"id":"00000000-0000-4000-8000-000000000003","type":"sandbox","name":"continuity-walk","state":"running","idle_stop_seconds":0,"ttl_seconds":null,"source_selection":{"secrets":{"organization":false}}}]'
reset_state "$unprojected" "$(runtime_doc "$POD_UID_1" 1 "$BOUND_1")"
run_dev_env "$CHECK" read "$NAME" "$TEST_TMP/unprojected.json"
[[ "$(cat "$TEST_TMP/unprojected.json")" == '{"unavailable":true}' ]] \
  || fail "expected unprojected Sandbox to read unavailable, got: $(cat "$TEST_TMP/unprojected.json")"
unproj_cmp="$("$CHECK" compare "$TEST_TMP/unprojected.json" "$TEST_TMP/unprojected.json")"
[[ "$unproj_cmp" == '[dev-acceptance] pod-continuity not-observed reason=unavailable' ]] \
  || fail "unexpected compare output for unprojected Sandbox: $unproj_cmp"

# 6. Stopped or missing Sandbox reads missing; missing before -> no-before.
reset_state '[]' ''
run_dev_env "$CHECK" read "$NAME" "$TEST_TMP/missing.json"
[[ "$(cat "$TEST_TMP/missing.json")" == '{"missing":true}' ]] \
  || fail "expected missing Sandbox to read missing"

reset_state '[]' "$(runtime_doc "$POD_UID_1" 1 "$BOUND_1")"
run_dev_env "$ENSURE" "$NAME" >/dev/null
run_dev_env "$CHECK" read "$NAME" "$TEST_TMP/observed.json"
no_before="$("$CHECK" compare "$TEST_TMP/missing.json" "$TEST_TMP/observed.json")"
[[ "$no_before" == '[dev-acceptance] pod-continuity not-observed reason=no-before' ]] \
  || fail "expected no-before, got: $no_before"

# 7. Refuses non-Dev server or malformed API key without touching cw.
reset_state '[]' ''
if env -i PATH="/usr/bin:/bin" TMPDIR="$TEST_TMP" FAKE_STATE="$TEST_TMP/state" \
     CW_BIN="$TEST_TMP/bin/cw" CODEWIRE_SERVER_URL=https://codewire.sh \
     CODEWIRE_DEV_SMOKE_API_KEY="$API_KEY" \
     "$CHECK" read "$NAME" "$TEST_TMP/refused.json" >/dev/null 2>&1; then
  fail 'non-Dev server was accepted'
fi
[[ ! -s "$TEST_TMP/state/calls" ]] || fail 'refused invocation reached cw'

# 8. End-to-end rehearsal contract: feed the exact stdout lines emitted by
#    check-pod-continuity.sh into verify-release-tag-receipt.sh.
e2e_repo="$TEST_TMP/e2e-repo"
e2e_bin="$TEST_TMP/e2e-bin"
mkdir -p "$e2e_repo" "$e2e_bin"
git init -q -b main "$e2e_repo"
git -C "$e2e_repo" config user.name 'Continuity Rehearsal'
git -C "$e2e_repo" config user.email rehearsal@test.invalid
git -C "$e2e_repo" config tag.gpgSign false
printf 'release\n' >"$e2e_repo/app.txt"
git -C "$e2e_repo" add app.txt
git -C "$e2e_repo" -c commit.gpgsign=false commit -q -m 'candidate'
cand_sha="$(git -C "$e2e_repo" rev-parse HEAD)"
git -C "$e2e_repo" tag -a -m v1.0.0 v1.0.0
tag_obj="$(git -C "$e2e_repo" rev-parse refs/tags/v1.0.0)"
git -C "$e2e_repo" remote add origin https://git.example.invalid/codewire/codewire.git

real_git="$(command -v git)"
cat >"$e2e_bin/git" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  'verify-tag '*) exit 0 ;;
  'remote get-url origin') printf 'https://git.example.invalid/codewire/codewire.git\n' ;;
  'ls-remote origin refs/heads/main') printf '%s\trefs/heads/main\n' "$E2E_SHA" ;;
  *) exec "$REAL_GIT" "$@" ;;
esac
EOF

cat >"$e2e_bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
output='' url=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) output="$2"; shift 2 ;;
    --config|--proto|--connect-timeout|--max-time|--write-out) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
cat >/dev/null
path="${url#https://git.example.invalid/api/v1/repos/}"
case "$path" in
  codewire/codewire/actions/runs\?head_sha=*workflow_id=ci.yaml*)
    printf '{"workflow_runs":[{"id":701,"commit_sha":"%s","workflow_id":"ci.yaml","status":"success","event":"push","prettyref":"main","created":"2099-01-01T00:00:00Z"}]}' "$E2E_SHA" >"$output" ;;
  codewire/codewire/actions/runs/701)
    printf '{"id":701,"commit_sha":"%s","workflow_id":"ci.yaml","status":"success","event":"push","prettyref":"main","created":"2099-01-01T00:00:00Z"}' "$E2E_SHA" >"$output" ;;
  codewire/codewire/actions/runs/701/jobs)
    printf '[{"id":702,"run_id":701,"name":"Required verification","status":"success","attempt":1},{"id":703,"run_id":701,"name":"Verification selection","status":"success","attempt":1},{"id":704,"run_id":701,"name":"Policy verification","status":"success","attempt":1}]' >"$output" ;;
  codewire/codewire/actions/jobs/703/logs\?attempt=1)
    printf '2099-01-01T00:00:01Z selection=|valid:v3|policy|complete|\n' >"$output" ;;
  codewire/codewire/actions/runs\?*workflow_id=cw-release-dry-run.yaml*)
    printf '{"workflow_runs":[{"id":902,"commit_sha":"%s","workflow_id":"cw-release-dry-run.yaml","status":"success","event":"","prettyref":"main","created":"2099-01-01T00:00:00Z"}]}' "$E2E_SHA" >"$output" ;;
  codewire/codewire/actions/runs/902)
    printf '{"id":902,"commit_sha":"%s","workflow_id":"cw-release-dry-run.yaml","status":"success","event":"","prettyref":"main","created":"2099-01-01T00:00:00Z"}' "$E2E_SHA" >"$output" ;;
  codewire/codewire/actions/runs/902/jobs)
    printf '[{"id":9020,"run_id":902,"name":"Refuse anything but protected main","status":"success","attempt":1},{"id":9022,"run_id":902,"name":"Assemble and verify the unsigned four-target delivery","status":"success","attempt":1},{"id":9023,"run_id":902,"name":"Walk a local VM on the Mac","status":"success","attempt":1}]' >"$output" ;;
  codewire/codewire/actions/jobs/9020/logs\?attempt=1)
    printf '2099-01-01T00:00:01Z verified main\n' >"$output" ;;
  codewire/codewire/actions/jobs/9022/logs\?attempt=1)
    printf '2099-01-01T00:00:02Z cw-release: verified targets=4 version=v1.0.0 runtime_equal=true signed=false\n' >"$output" ;;
  codewire/codewire/actions/jobs/9023/logs\?attempt=1)
    printf '2099-01-01T00:00:03Z local-vm: all checks PASS\n' >"$output" ;;
  codewire/deploy/actions/runs\?workflow_id=promote-dev.yaml\&status=success*)
    printf '{"workflow_runs":[{"id":801,"commit_sha":"%s","workflow_id":"promote-dev.yaml","status":"success","event":"","prettyref":"main","created":"2099-01-01T00:00:00Z"}]}' "$E2E_SHA" >"$output" ;;
  codewire/deploy/actions/runs\?workflow_id=promote-dev.yaml\&status=failure*)
    if [ "${E2E_FAIL_REPLACED:-0}" = 1 ]; then
      printf '{"workflow_runs":[{"id":799,"commit_sha":"%s","workflow_id":"promote-dev.yaml","status":"failure","event":"","prettyref":"main","created":"2099-01-01T00:00:00Z"}]}' "$E2E_SHA" >"$output"
    else
      printf '{"workflow_runs":[]}' >"$output"
    fi ;;
  codewire/deploy/actions/runs\?workflow_id=promote-dev.yaml\&status=cancelled*)
    printf '{"workflow_runs":[]}' >"$output" ;;
  codewire/deploy/actions/runs/801)
    printf '{"id":801,"commit_sha":"%s","workflow_id":"promote-dev.yaml","status":"success","event":"","prettyref":"main","created":"2099-01-01T00:00:00Z"}' "$E2E_SHA" >"$output" ;;
  codewire/deploy/actions/runs/801/jobs)
    printf '[{"id":811,"run_id":801,"name":"Commit one complete dev release","status":"success","attempt":1},{"id":813,"run_id":801,"name":"Run exact-source Dev acceptance smokes","status":"success","attempt":1}]' >"$output" ;;
  codewire/deploy/actions/runs/799)
    printf '{"id":799,"commit_sha":"%s","workflow_id":"promote-dev.yaml","status":"failure","event":"","prettyref":"main","created":"2099-01-01T00:00:00Z"}' "$E2E_SHA" >"$output" ;;
  codewire/deploy/actions/runs/799/jobs)
    printf '[{"id":791,"run_id":799,"name":"Commit one complete dev release","status":"success","attempt":1},{"id":793,"run_id":799,"name":"Run exact-source Dev acceptance smokes","status":"failure","attempt":1}]' >"$output" ;;
  codewire/deploy/actions/jobs/811/logs\?attempt=1|codewire/deploy/actions/jobs/791/logs\?attempt=1)
    printf '2099-01-01T00:01:00Z Checked out exact Codewire source %s\n' "$E2E_SHA" >"$output" ;;
  codewire/deploy/actions/jobs/813/logs\?attempt=1)
    printf '2099-01-01T00:02:00Z %s\n2099-01-01T00:02:01Z Checked out exact Codewire source %s\n' "$E2E_ACCEPTED_LINE" "$E2E_SHA" >"$output" ;;
  codewire/deploy/actions/jobs/793/logs\?attempt=1)
    printf '2099-01-01T00:01:30Z %s\n2099-01-01T00:01:31Z Checked out exact Codewire source %s\n' "$E2E_REPLACED_LINE" "$E2E_SHA" >"$output" ;;
  *) printf 'unexpected mock path: %s\n' "$path" >&2; printf 404; exit 0 ;;
esac
printf 200
EOF
chmod +x "$e2e_bin/git" "$e2e_bin/curl"

run_receipt() { # ACCEPTED_LINE FAIL_REPLACED REPLACED_LINE
  (
    cd "$e2e_repo" && env \
      PATH="$e2e_bin:$PATH" \
      REAL_GIT="$real_git" \
      E2E_SHA="$cand_sha" \
      E2E_ACCEPTED_LINE="$1" \
      E2E_FAIL_REPLACED="$2" \
      E2E_REPLACED_LINE="$3" \
      PREFLIGHT_RELEASE_TAG_REF=refs/tags/v1.0.0 \
      PREFLIGHT_RELEASE_TAG_OBJECT_SHA="$tag_obj" \
      PREFLIGHT_PUSH_REMOTE_NAME=origin \
      GITHUB_SERVER_URL=https://git.example.invalid \
      GITEA_TOKEN=rehearsal-token \
      "$RECEIPT" 2>&1
  )
}

# Rehearsed `held` line is accepted by the release receipt.
receipt_ok="$(run_receipt "$held_line" 0 '')"
grep -Fxq 'release_tag_receipt=accepted' <<<"$receipt_ok" \
  || fail "release receipt rejected held rehearsal line: $receipt_ok"

# Rehearsed `replaced cause=generation` line in a failed delivery is refused
# even when a later green delivery logged `held`.
receipt_refused="$(run_receipt "$held_line" 1 "$gen_line")"
grep -Fxq 'release_tag_receipt=fallback' <<<"$receipt_refused" \
  || fail "release receipt accepted replaced rehearsal candidate: $receipt_refused"
grep -Fxq 'release_tag_reason=dev-pod-replaced' <<<"$receipt_refused" \
  || fail "release receipt gave wrong reason for replaced rehearsal: $receipt_refused"

printf 'check-pod-continuity tests: read, rehearse (held/pod/generation/rebind), fail-closed and receipt contract checked\n'
