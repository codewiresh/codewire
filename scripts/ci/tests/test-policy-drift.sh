#!/usr/bin/env bash
# Offline contract for the pre-merge policy drift check (#3821): the Pod
# builder, the check's verdicts, the token helper and the source clone, with
# fake deploy guards, a fake kyverno and a fake git. No network or credential.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BUILDER="$ROOT/scripts/ci/verify/kyverno-pods-from-goldens.py"
CHECK="$ROOT/scripts/ci/verify/check-policy-drift.sh"
TOKEN="$ROOT/scripts/ci/setup/fetch-forgejo-policy-drift-token.sh"
CLONE="$ROOT/scripts/ci/verify/clone-policy-drift-sources.sh"
GOLDENS="$ROOT/crates/codewire-orchestration/tests/fixtures/sandbox"
REGISTRY=registry.example.com

fail() {
  printf '[test-policy-drift] ERROR: %s\n' "$*" >&2
  exit 1
}

work="$(mktemp -d "${TMPDIR:-/tmp}/test-policy-drift.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

# A policy carrying only what the builder reads: the approved DinD images.
cat >"$work/policy.yaml" <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: fixture
spec:
  rules:
  - name: enforce-baseline-except-approved-dind
    validate:
      podSecurity:
        exclude:
        - controlName: Privileged Containers
          images:
          - docker.io/library/docker:29.7.1-dind@sha256:e8faad5a8dc5279dff929afc5449f2791736912fff9f99351d742db2fad01b4c
          - docker.io/library/docker:29.9.2-dind@sha256:9e79b879b177fbd72c34376a3dd3d91747da5db49e1f560f76aea59561471977
EOF

# --- the Pod builder ---
cases="$(python3 -I -B "$BUILDER" "$GOLDENS" "$work/policy.yaml" "$REGISTRY" "$work/pods")"
for name in pass-confidential-sandboxtemplate \
  pass-confidential-broker-sandboxtemplate pass-standard-sandboxtemplate \
  deny-mount-registry deny-mount-renamed deny-mount-script deny-runc deny-dind-digest \
  deny-privileged-workspace deny-privileged-init-numeric-name deny-devnet-disk \
  deny-standard-disk-writable deny-standard-two-kvm; do
  grep -qw -- "$name" <<<"$cases" || fail "the builder made no $name case"
done
for retired in warm-pool-sandboxtemplate warm-pool-subfolder-sandboxtemplate \
  identity-free-sandboxtemplate warm-pool-broker-sandboxtemplate \
  environment-broker-sandboxtemplate; do
  grep -qw -- "pass-$retired" <<<"$cases" && fail "retired commodity golden $retired must not be emitted as pass-*"
  grep -qw -- "deny-$retired" <<<"$cases" && fail "retired commodity golden $retired must not be emitted as deny-* yet"
done
# The numeric-name control is the warm-pool Pod plus mount-workspace's copy named 1.
python3 -I - "$work/pods" <<'PY'
import json, pathlib, sys
pods = pathlib.Path(sys.argv[1])
deny = json.loads((pods / "deny-privileged-init-numeric-name.json").read_text())
inits = deny["spec"]["initContainers"]
assert inits[-1]["name"] == "1", inits[-1]["name"]
mount = next(c for c in inits if c["name"] == "mount-workspace")
assert {**inits[-1], "name": "mount-workspace"} == mount, "the copy differs from mount-workspace beyond its name"
assert inits[-1]["securityContext"]["privileged"] is True
PY
# The disk-backed control is the broker warm-pool Pod with only its device volume changed.
python3 -I - "$work/pods" "$GOLDENS" "$work/policy.yaml" "$REGISTRY" <<'PY'
import json, pathlib, sys
pods = pathlib.Path(sys.argv[1])
deny = json.loads((pods / "deny-devnet-disk.json").read_text())
devnet = [v for v in deny["spec"]["volumes"] if v["name"] == "egress-devnet"]
assert devnet == [{"name": "egress-devnet", "emptyDir": {}}], devnet
assert deny["spec"]["runtimeClassName"] == "commodity", deny["spec"]["runtimeClassName"]
# The standard controls are its Pod with only the disk mount or the device
# count changed, and its image disk names the hosted registry.
good = json.loads((pods / "pass-standard-sandboxtemplate.json").read_text())
[disk] = [v for v in good["spec"]["volumes"] if "image" in v]
assert disk["image"]["reference"].startswith("registry.example.com/codewire/workspace-disk@sha256:"), disk
for name, path, value in (
    ("deny-standard-disk-writable", ("volumeMounts", disk["name"], "readOnly"), False),
    ("deny-standard-two-kvm", ("resources", "limits", "codewire.sh/kvm"), "2"),
):
    deny = json.loads((pods / f"{name}.json").read_text())
    expected = json.loads(json.dumps(good))
    workspace = expected["spec"]["containers"][0]
    if path[0] == "volumeMounts":
        next(m for m in workspace["volumeMounts"] if m["name"] == path[1])[path[2]] = value
    else:
        workspace[path[0]][path[1]][path[2]] = value
    deny["metadata"]["name"] = expected["metadata"]["name"] = ""
    assert deny == expected, f"{name} differs from the standard Pod beyond its one change"
PY
python3 -I - "$work/pods" "$REGISTRY" <<'PY'
import json, pathlib, re, sys
pods = pathlib.Path(sys.argv[1])
hosted = 0
for path in pods.glob("pass-*.json"):
    pod = json.loads(path.read_text())
    assert pod["metadata"]["namespace"] == "dev-sandboxes", path
    assert pod["metadata"]["labels"]["agents.x-k8s.io/sandbox-name-hash"], path
    for container in pod["spec"].get("initContainers", []) + pod["spec"]["containers"]:
        image = container["image"]
        assert "registry.example.invalid" not in image and not image.endswith(":golden"), (path, image)
        hosted += image.startswith(sys.argv[2] + "/codewire/")
        if container["name"] == "dind":
            # Each DinD image is the policy's approved image of its version.
            assert re.fullmatch(r"docker\.io/library/docker:29\.(7\.1|9\.2)-dind@sha256:(e8faad5a|9e79b879)[0-9a-f]{56}", image), image
# The placeholder registry becomes the configured hosted one.
assert hosted, "no image names the hosted registry"
warm = json.loads((pods / "deny-mount-script.json").read_text())
mount = next(c for c in warm["spec"]["initContainers"] if c["name"] == "mount-workspace")
assert mount["command"][-1] == "true"
PY

# A SandboxTemplate golden nobody classified, or a hosted one gone, is refused.
mkdir "$work/goldens"
cp "$GOLDENS"/*sandboxtemplate*.golden.json "$work/goldens/"
cp "$work/goldens/warm-pool-sandboxtemplate.golden.json" "$work/goldens/new-sandboxtemplate.golden.json"
python3 -I -B "$BUILDER" "$work/goldens" "$work/policy.yaml" "$REGISTRY" "$work/unknown" 2>"$work/err" &&
  fail 'an unclassified golden was accepted'
grep -q 'unclassified SandboxTemplate goldens: new-sandboxtemplate' "$work/err" || fail 'unclassified golden not named'
# A hosted-when-present golden is built and checked when it exists, and not
# required while it doesn't (the goldens above have none).
mkdir "$work/present"
cp "$GOLDENS"/*sandboxtemplate*.golden.json "$work/present/"
cp "$work/present/standard-sandboxtemplate.golden.json" "$work/present/warm-pool-standard-sandboxtemplate.golden.json"
python3 -I -B "$BUILDER" "$work/present" "$work/policy.yaml" "$REGISTRY" "$work/present-out" 2>"$work/err" ||
  fail 'a present hosted-when-present golden was refused'
[ -f "$work/present-out/pass-warm-pool-standard-sandboxtemplate.json" ] ||
  fail 'a present hosted-when-present golden was not checked'
rm "$work/goldens/new-sandboxtemplate.golden.json" "$work/goldens/confidential-sandboxtemplate.golden.json"
python3 -I -B "$BUILDER" "$work/goldens" "$work/policy.yaml" "$REGISTRY" "$work/missing" 2>"$work/err" &&
  fail 'a missing hosted golden was accepted'
grep -q 'missing hosted SandboxTemplate goldens: confidential-sandboxtemplate' "$work/err" ||
  fail 'missing golden not named'
# A tree from before the TUN device's volume (#5667): named, not a crash.
cp "$GOLDENS/confidential-sandboxtemplate.golden.json" "$work/goldens/"
python3 -I -B - "$work/goldens/warm-pool-broker-sandboxtemplate.golden.json" <<'PY'
import json, sys
path = sys.argv[1]
golden = json.load(open(path))
spec = golden["spec"]["podTemplate"]["spec"]
spec["volumes"] = [v for v in spec["volumes"] if v["name"] != "egress-devnet"]
json.dump(golden, open(path, "w"))
PY
python3 -I -B "$BUILDER" "$work/goldens" "$work/policy.yaml" "$REGISTRY" "$work/stale" 2>"$work/err" &&
  fail 'a broker golden without its TUN device volume was accepted'
grep -q 'warm-pool-broker-sandboxtemplate has 0 egress-devnet volumes, not one; a tree from before #5667 needs main merged' \
  "$work/err" || fail 'a broker golden without its TUN device volume is not named'
# A tree from before the standard profile (#5602): its golden is missing, and
# the refusal says to merge main.
rm "$work/goldens/standard-sandboxtemplate.golden.json"
python3 -I -B "$BUILDER" "$work/goldens" "$work/policy.yaml" "$REGISTRY" "$work/no-standard" 2>"$work/err" &&
  fail 'a tree without the standard golden was accepted'
grep -q 'missing hosted SandboxTemplate goldens: standard-sandboxtemplate; a tree from before a golden was added needs main merged' \
  "$work/err" || fail 'the missing standard golden is not named'
# A golden committed as a symlink names a file outside the tree: refused, not read.
mkdir "$work/linked"
cp "$GOLDENS"/*sandboxtemplate*.golden.json "$work/linked/"
printf '{"spec":{"podTemplate":{"spec":{"containers":[{"name":"runner-secret","image":"x"}]}}}}\n' >"$work/outside.json"
rm "$work/linked/confidential-sandboxtemplate.golden.json"
ln -s "$work/outside.json" "$work/linked/confidential-sandboxtemplate.golden.json"
python3 -I -B "$BUILDER" "$work/linked" "$work/policy.yaml" "$REGISTRY" "$work/linked-out" 2>"$work/err" &&
  fail 'a symlinked golden was read'
grep -q 'confidential-sandboxtemplate.golden.json is not a regular file of the tree' "$work/err" ||
  fail 'the symlinked golden is not named'
ln -s "$GOLDENS" "$work/linked-dir"
python3 -I -B "$BUILDER" "$work/linked-dir" "$work/policy.yaml" "$REGISTRY" "$work/linked-dir-out" 2>"$work/err" &&
  fail 'a symlinked goldens directory was read'
printf 'kind: ConfigMap\n' >"$work/no-dind.yaml"
python3 -I -B "$BUILDER" "$GOLDENS" "$work/no-dind.yaml" "$REGISTRY" "$work/nodind" 2>"$work/err" &&
  fail 'a policy approving no DinD image was accepted'
python3 -I -B "$BUILDER" "$GOLDENS" "$work/policy.yaml" "https://$REGISTRY/x" "$work/badregistry" 2>"$work/err" &&
  fail 'a registry that is not a host was accepted'
grep -q 'REGISTRY must be a registry host' "$work/err" || fail 'the bad registry is not named'

# --- the check's verdicts, with fake deploy guards and a fake kyverno ---
mkdir -p "$work/source" "$work/deploy/scripts" "$work/infra/clusters"
git -C "$work/source" init --quiet
mkdir -p "$work/source/crates/codewire-orchestration/tests/fixtures"
cp -R "$GOLDENS" "$work/source/crates/codewire-orchestration/tests/fixtures/sandbox"
for cluster in example-dev example-prod; do
  mkdir -p "$work/infra/clusters/$cluster/infrastructure/kyverno-policies"
  cp "$work/policy.yaml" "$work/infra/clusters/$cluster/infrastructure/kyverno-policies/sandbox-runtime-security.yaml"
done
cat >"$work/deploy/scripts/render.py" <<'PY'
import os, sys
assert sys.argv[2:] == ["--source-directory", sys.argv[3], "--deploy-directory", sys.argv[5]]
if sys.argv[1] == "check-source-policy":
    if os.environ.get("FAKE_GUARD_REFUSES"):
        print("render error: hosted policy refused the source:\n  dev: workloads: synthetic", file=sys.stderr)
        sys.exit(1)
    print("hosted policy passed for every environment at hosted commit " + "a" * 40)
elif sys.argv[1] == "check-source-placeholders":
    if os.environ.get("FAKE_PLACEHOLDER_REFUSES"):
        print("render error: Dev effective workloads contain source placeholders: 192.0.2.1", file=sys.stderr)
        sys.exit(1)
    print("Dev effective workloads hold no source placeholder at hosted commit " + "a" * 40)
else:
    sys.exit(f"unexpected render.py command {sys.argv[1]}")
PY
# The fake kyverno refuses every deny-* case, admits every pass-* case, and
# flips one named case when told to.
cat >"$work/kyverno" <<'SH'
#!/usr/bin/env bash
case_file="$4"
name="$(basename "$case_file" .json)"
refused=0
[[ "$name" == deny-* ]] && refused=1
[[ "$name" == "${FAKE_FLIP:-}" ]] && refused=$((1 - refused))
[[ "$name" == "${FAKE_ERROR:-}" ]] && { echo 'pass: 0, fail: 0, warn: 0, error: 1, skip: 0'; exit 1; }
if [[ "$refused" -eq 1 ]]; then
  printf '1 - deny-privileged validation failure: synthetic\npass: 5, fail: 1, warn: 0, error: 0, skip: 0\n'
  exit 1
fi
echo 'pass: 6, fail: 0, warn: 0, error: 0, skip: 0'
SH
chmod +x "$work/kyverno"
run_check() {
  CODEWIRE_IMAGE_REGISTRY="${FAKE_REGISTRY-$REGISTRY}" \
    "$CHECK" "$work/source" "$work/deploy" "$work/infra" "$work/kyverno" >"$work/out" 2>&1
}

run_check || { cat "$work/out" >&2; fail 'a tree every policy admits failed'; }
grep -q 'passed: deploy guards and all 2 clusters admit this tree' "$work/out" || fail 'no pass line'
FAKE_REGISTRY='' run_check && fail 'a check with no registry passed'
grep -q 'CODEWIRE_IMAGE_REGISTRY is not set' "$work/out" || fail 'the missing registry is not named'

# The tree's goldens directory replaced by a link to elsewhere is refused.
mv "$work/source/crates/codewire-orchestration/tests/fixtures/sandbox" "$work/elsewhere"
ln -s "$work/elsewhere" "$work/source/crates/codewire-orchestration/tests/fixtures/sandbox"
run_check && fail 'a linked goldens directory passed'
grep -q 'not a directory of the tree under test' "$work/out" || fail 'the linked directory is not named'
rm "$work/source/crates/codewire-orchestration/tests/fixtures/sandbox"
mv "$work/elsewhere" "$work/source/crates/codewire-orchestration/tests/fixtures/sandbox"

FAKE_GUARD_REFUSES=1 run_check && fail 'a deploy guard refusal passed'
grep -q 'REFUSED by codewire/deploy scripts/hosted_policy' "$work/out" || fail 'the deploy refusal does not name deploy'
grep -q 'Dev effective workloads hold no source placeholder' "$work/out" ||
  fail 'a hosted guard refusal skipped the placeholder check'
FAKE_PLACEHOLDER_REFUSES=1 run_check && fail 'a tree Dev'"'"'s next promotion refuses passed'
grep -q "REFUSED by codewire/deploy scripts/render.py: Dev's next promotion would refuse this tree" "$work/out" ||
  fail 'the placeholder refusal does not say which check refused'
grep -q 'contain source placeholders: 192.0.2.1' "$work/out" || fail 'the placeholder refusal hides what deploy found'

FAKE_FLIP=pass-confidential-sandboxtemplate run_check && fail 'an inadmissible Pod passed'
grep -q 'REFUSED by infrastructure clusters/example-dev/' "$work/out" || fail 'the infra refusal does not name the policy'
grep -q 'land the infra pull request' "$work/out" || fail 'the infra refusal gives no next step'

FAKE_FLIP=deny-mount-script run_check && fail 'an admitted control case passed'
grep -q 'admitted the control case deny-mount-script' "$work/out" || fail 'the control failure is not named'

FAKE_ERROR=pass-standard-sandboxtemplate run_check && fail 'a kyverno error passed'
grep -q 'kyverno errored' "$work/out" || fail 'the kyverno error is not named'

# The clusters come from the infrastructure checkout. One policy is not Dev and
# Production, so the check refuses to pass on it.
mv "$work/infra/clusters/example-prod" "$work/example-prod"
run_check && fail 'a checkout with one sandbox policy passed'
grep -q 'has a sandbox policy for 1 clusters' "$work/out" || fail 'the missing cluster policy is not named'
mv "$work/example-prod" "$work/infra/clusters/example-prod"

# --- the token helper refuses until the integration has an audience ---
grep -q "^readonly audience=''$" "$TOKEN" && {
  ACTIONS_ID_TOKEN_REQUEST_URL='https://forgejo.invalid/x?y=1' ACTIONS_ID_TOKEN_REQUEST_TOKEN=abcdefghijklmnopqrstuvwxyz \
    "$TOKEN" "$work/token-out" 2>"$work/err" && fail 'the token helper ran with no audience'
  grep -q 'no recorded audience yet' "$work/err" || fail 'the missing audience is not named'
  [[ ! -e "$work/token-out" ]] || fail 'the token helper wrote a token with no audience'
}

# --- the source clone keeps no credential ---
cat >"$work/git" <<'SH'
#!/usr/bin/env bash
if [[ "$1" == clone ]]; then
  target="${!#}"
  printf '%s\n' "${@: -2:1}" >>"$CLONE_LOG"
  # The credential is only in the private configuration git was handed.
  grep -q 'extraHeader = Authorization: Bearer aaa.bbb.ccc' "$GIT_CONFIG_GLOBAL" || exit 9
  mkdir -p "$target/.git"
  [[ -n "${FAKE_LEAK:-}" ]] && printf 'leak\n' >"$target/.git/leaked"
  exit 0
fi
if [[ "$1" == -C && "$3" == config ]]; then
  [[ -e "$2/.git/leaked" ]] && { echo 'http.https://forge.example.com/.extraheader x'; exit 0; }
  exit 1
fi
if [[ "$1" == -C && "$3" == rev-parse ]]; then echo "$(printf 'b%.0s' {1..40})"; exit 0; fi
exit 3
SH
chmod +x "$work/git"
mkdir "$work/clones"
printf 'aaa.bbb.ccc\n' >"$work/jwt"
export GITHUB_SERVER_URL=https://forge.example.com CODEWIRE_POLICY_DRIFT_INFRA_REPOSITORY=example/infra
export CLONE_LOG="$work/clone-urls"
GIT_BIN="$work/git" "$CLONE" "$work/jwt" "$work/clones" >"$work/out" 2>&1 || { cat "$work/out" >&2; fail 'the clone failed'; }
[[ "$(cat "$CLONE_LOG")" == $'https://forge.example.com/codewire/deploy.git\nhttps://forge.example.com/example/infra.git' ]] ||
  fail "the clones did not come from the configured forge and repository: $(cat "$CLONE_LOG")"
[[ ! -e "$work/jwt" ]] || fail 'the token file survived the clone'
[[ -d "$work/clones/deploy/.git" && -d "$work/clones/infra/.git" ]] || fail 'both repositories were not cloned'
! grep -rq 'aaa.bbb.ccc' "$work/clones" || fail 'a clone holds the token'
mkdir "$work/leaky"
printf 'aaa.bbb.ccc\n' >"$work/jwt"
FAKE_LEAK=1 GIT_BIN="$work/git" "$CLONE" "$work/jwt" "$work/leaky" >"$work/out" 2>&1 && fail 'a clone that kept a credential passed'
grep -q 'kept a credential' "$work/out" || fail 'the kept credential is not named'
printf 'not-a-jwt\n' >"$work/jwt"
mkdir "$work/bad"
GIT_BIN="$work/git" "$CLONE" "$work/jwt" "$work/bad" >"$work/out" 2>&1 && fail 'a malformed token was used'
# With no infrastructure repository configured, nothing is read or cloned.
printf 'aaa.bbb.ccc\n' >"$work/jwt"
mkdir "$work/unconfigured"
CODEWIRE_POLICY_DRIFT_INFRA_REPOSITORY='' GIT_BIN="$work/git" "$CLONE" "$work/jwt" "$work/unconfigured" >"$work/out" 2>&1 &&
  fail 'a clone with no infrastructure repository ran'
grep -q 'CODEWIRE_POLICY_DRIFT_INFRA_REPOSITORY must be OWNER/NAME' "$work/out" || fail 'the missing repository is not named'
[[ -e "$work/jwt" ]] || fail 'an unconfigured clone consumed the token'

# --- a pull request based on another branch is not checked, and says so ---
# The workflow's own selection step runs against a fake event: into main it
# selects both commits; based on another branch it fails before any token,
# naming the base, and selects nothing (#4686).
python3 -I - "$ROOT/.gitea/workflows/policy-drift.yml" >"$work/selection.sh" <<'PY'
import sys
import yaml
steps = yaml.safe_load(open(sys.argv[1]))["jobs"]["policy-drift"]["steps"]
print(next(step["run"] for step in steps if step.get("id") == "selection"))
PY
select_on() {
  local base_ref="$1"
  jq -n --arg ref "$base_ref" --arg head "$(printf 'a%.0s' {1..40})" --arg base "$(printf 'b%.0s' {1..40})" \
    '{pull_request: {head: {sha: $head}, base: {ref: $ref, sha: $base}}}' >"$work/event.json"
  : >"$work/selected"
  EVENT_PATH="$work/event.json" FORGEJO_OUTPUT="$work/selected" bash "$work/selection.sh" >"$work/out" 2>&1
}
select_on main || { cat "$work/out" >&2; fail 'a pull request into main was not selected'; }
grep -qx "head_sha=$(printf 'a%.0s' {1..40})" "$work/selected" || fail 'the selection did not name the head'
select_on stranded-leases-4518 && fail 'a pull request based on another branch was checked'
grep -qx '::error::Policy drift not checked: base is stranded-leases-4518. After retargeting to main, push again (or merge main in) to run the check (#4686).' "$work/out" ||
  fail "the stacked base is not named: $(cat "$work/out")"
[[ ! -s "$work/selected" ]] || fail 'a stacked pull request selected commits'
select_on $'evil\n::warning::x' && fail 'a base with a newline was checked'
grep -q '^::error::Policy drift not checked: base is another branch\.' "$work/out" || fail 'an unprintable base was echoed'

# --- merge-onto evaluation: unrelated PR on pre-pin base passes once main is synced ---
mkdir -p "$work/merge-deploy/scripts"
cat >"$work/merge-deploy/scripts/render.py" <<'PY'
import os, subprocess, sys
assert sys.argv[2:] == ["--source-directory", sys.argv[3], "--deploy-directory", sys.argv[5]]
source = sys.argv[3]
status = subprocess.run(
    ["git", "-C", source, "status", "--porcelain=v1", "--untracked-files=all"],
    check=True, capture_output=True, text=True,
).stdout
assert status == "", f"expected clean checkout, got: {status!r}"
pin = subprocess.run(
    ["git", "-C", source, "show", "HEAD:deployments/k8s/orchestration/pod-runtime-image.digest"],
    check=True, capture_output=True, text=True,
).stdout.strip()
expected = os.environ["EXPECTED_POD_RUNTIME_PIN"]
if sys.argv[1] == "check-source-policy":
    if pin != expected:
        print(f"render error: pod-runtime pin {pin} != {expected}", file=sys.stderr)
        sys.exit(1)
    print("hosted policy passed for every environment at hosted commit " + "a" * 40)
elif sys.argv[1] == "check-source-placeholders":
    print("Dev effective workloads hold no source placeholder at hosted commit " + "a" * 40)
else:
    sys.exit(f"unexpected render.py command {sys.argv[1]}")
PY

old_pin="sha256:$(printf '0%.0s' {1..64})"
new_pin="sha256:$(printf '1%.0s' {1..64})"
bad_pin="sha256:$(printf '2%.0s' {1..64})"
mkdir -p "$work/merge-repo"
git -C "$work/merge-repo" init --quiet -b main
git -C "$work/merge-repo" config user.name test
git -C "$work/merge-repo" config user.email test@invalid
mkdir -p "$work/merge-repo/deployments/k8s/orchestration" \
  "$work/merge-repo/crates/codewire-orchestration/tests/fixtures"
cp -R "$GOLDENS" "$work/merge-repo/crates/codewire-orchestration/tests/fixtures/sandbox"
printf '%s\n' "$old_pin" >"$work/merge-repo/deployments/k8s/orchestration/pod-runtime-image.digest"
printf 'base\n' >"$work/merge-repo/unrelated.txt"
git -C "$work/merge-repo" add -A
git -C "$work/merge-repo" commit --quiet -m 'base with old pin'
base_pre_pin="$(git -C "$work/merge-repo" rev-parse HEAD)"

# main advances with the synced pod-runtime pin (recorded as refs/remotes/origin/main).
printf '%s\n' "$new_pin" >"$work/merge-repo/deployments/k8s/orchestration/pod-runtime-image.digest"
git -C "$work/merge-repo" add deployments/k8s/orchestration/pod-runtime-image.digest
git -C "$work/merge-repo" commit --quiet -m 'sync pod-runtime pin on main'
synced_main="$(git -C "$work/merge-repo" rev-parse HEAD)"
git -C "$work/merge-repo" update-ref refs/remotes/origin/main "$synced_main"

# Unrelated PR based on pre-pin base_pre_pin does not touch pod-runtime-image.digest.
git -C "$work/merge-repo" checkout --quiet -b pr-unrelated "$base_pre_pin"
printf 'unrelated change\n' >"$work/merge-repo/unrelated.txt"
git -C "$work/merge-repo" add unrelated.txt
git -C "$work/merge-repo" commit --quiet -m 'unrelated PR change'
pr_head="$(git -C "$work/merge-repo" rev-parse HEAD)"

# Without --merge-onto, checking the stale PR head alone fails against the new deploy pin.
EXPECTED_POD_RUNTIME_PIN="$new_pin" CODEWIRE_IMAGE_REGISTRY="$REGISTRY" \
  "$CHECK" "$work/merge-repo" "$work/merge-deploy" "$work/infra" "$work/kyverno" >"$work/out" 2>&1 &&
  fail 'stale PR head unexpectedly passed without --merge-onto'
grep -q "pod-runtime pin $old_pin != $new_pin" "$work/out" ||
  fail 'stale PR failure did not report the mismatched pin'

# With --merge-onto refs/remotes/origin/main, the merged tree has main's synced pin and passes.
EXPECTED_POD_RUNTIME_PIN="$new_pin" CODEWIRE_IMAGE_REGISTRY="$REGISTRY" \
  "$CHECK" --merge-onto refs/remotes/origin/main \
  "$work/merge-repo" "$work/merge-deploy" "$work/infra" "$work/kyverno" >"$work/out" 2>&1 ||
  { cat "$work/out" >&2; fail 'unrelated PR on pre-pin base failed after main synced'; }
grep -q 'evaluating candidate .* merged onto refs/remotes/origin/main' "$work/out" ||
  fail 'merge-onto evaluation line missing'
grep -q 'passed: deploy guards and all 2 clusters admit this tree' "$work/out" ||
  fail 'merge-onto pass line missing'
[[ "$(git -C "$work/merge-repo" rev-parse HEAD)" == "$pr_head" ]] ||
  fail 'merge-onto mutated SOURCE HEAD'
[[ "$(git -C "$work/merge-repo" worktree list --porcelain | grep -c '^worktree ')" -eq 1 ]] ||
  fail 'merge-onto left a temporary worktree behind'

# A PR that actually modifies pod-runtime-image.digest to a drifted value still fails closed.
git -C "$work/merge-repo" checkout --quiet -b pr-drift "$synced_main"
printf '%s\n' "$bad_pin" >"$work/merge-repo/deployments/k8s/orchestration/pod-runtime-image.digest"
git -C "$work/merge-repo" add deployments/k8s/orchestration/pod-runtime-image.digest
git -C "$work/merge-repo" commit --quiet -m 'introduce pin drift'
EXPECTED_POD_RUNTIME_PIN="$new_pin" CODEWIRE_IMAGE_REGISTRY="$REGISTRY" \
  "$CHECK" --merge-onto refs/remotes/origin/main \
  "$work/merge-repo" "$work/merge-deploy" "$work/infra" "$work/kyverno" >"$work/out" 2>&1 &&
  fail 'PR that introduced pin drift passed under --merge-onto'
grep -q "pod-runtime pin $bad_pin != $new_pin" "$work/out" ||
  fail 'drifted PR refusal did not report the drifted pin'

# A PR that conflicts with origin/main on pod-runtime-image.digest fails closed.
git -C "$work/merge-repo" checkout --quiet -b pr-conflict "$base_pre_pin"
printf '%s\n' "$bad_pin" >"$work/merge-repo/deployments/k8s/orchestration/pod-runtime-image.digest"
git -C "$work/merge-repo" add deployments/k8s/orchestration/pod-runtime-image.digest
git -C "$work/merge-repo" commit --quiet -m 'conflicting pin edit'
EXPECTED_POD_RUNTIME_PIN="$new_pin" CODEWIRE_IMAGE_REGISTRY="$REGISTRY" \
  "$CHECK" --merge-onto refs/remotes/origin/main \
  "$work/merge-repo" "$work/merge-deploy" "$work/infra" "$work/kyverno" >"$work/out" 2>&1 &&
  fail 'conflicting PR passed under --merge-onto'
grep -q 'does not merge cleanly onto refs/remotes/origin/main' "$work/out" ||
  fail 'conflicting PR did not report clean-merge failure'

# A missing merge target ref fails closed instead of falling back to unmerged HEAD.
EXPECTED_POD_RUNTIME_PIN="$new_pin" CODEWIRE_IMAGE_REGISTRY="$REGISTRY" \
  "$CHECK" --merge-onto refs/remotes/origin/missing \
  "$work/merge-repo" "$work/merge-deploy" "$work/infra" "$work/kyverno" >"$work/out" 2>&1 &&
  fail 'missing --merge-onto ref passed'
grep -q 'merge target refs/remotes/origin/missing is not in SOURCE checkout' "$work/out" ||
  fail 'missing --merge-onto ref not named'

# A PR that replaces the sandbox goldens directory with a symlink still fails closed under --merge-onto.
git -C "$work/merge-repo" checkout --quiet -b pr-symlink "$synced_main"
git -C "$work/merge-repo" rm --quiet -r crates/codewire-orchestration/tests/fixtures/sandbox
mkdir -p "$work/merge-repo/crates/codewire-orchestration/tests/fixtures"
ln -s "$GOLDENS" "$work/merge-repo/crates/codewire-orchestration/tests/fixtures/sandbox"
git -C "$work/merge-repo" add crates/codewire-orchestration/tests/fixtures/sandbox
git -C "$work/merge-repo" commit --quiet -m 'symlink sandbox goldens'
EXPECTED_POD_RUNTIME_PIN="$new_pin" CODEWIRE_IMAGE_REGISTRY="$REGISTRY" \
  "$CHECK" --merge-onto refs/remotes/origin/main \
  "$work/merge-repo" "$work/merge-deploy" "$work/infra" "$work/kyverno" >"$work/out" 2>&1 &&
  fail 'symlinked sandbox goldens passed under --merge-onto'
grep -q 'not a directory of the tree under test' "$work/out" ||
  fail 'symlinked sandbox goldens not named under --merge-onto'

printf '[test-policy-drift] builder, verdicts, token, clone, base and merge-onto contracts passed\n'
