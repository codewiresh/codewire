#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly WORKFLOW="$ROOT/.gitea/workflows/deploy-dev.yaml"
readonly RUNTIME_BUILDER="$ROOT/scripts/ci/images/build-push-runtime-images.sh"
readonly RUNTIME_SIGNER="$ROOT/scripts/ci/images/sign-runtime-image-set.sh"
readonly RUNTIME_PUBLIC_KEY="$ROOT/scripts/ci/trust/codewire-runtime-signing.pub"
readonly LEGACY_GITHUB_GATEWAY_WORKFLOW="$ROOT/.github/workflows/build-gateway-image.yml"
readonly DEV_MESH_VALUES="$ROOT/deployments/k8s/mesh-dev/values.yaml"
readonly MESH_CHART="$ROOT/apps/cli/charts/codewire-mesh"

fail() {
  printf '[test-deploy-dev] ERROR: %s\n' "$*" >&2
  exit 1
}

bash -n "$0"

if grep -q '^  workflow_dispatch:' "$WORKFLOW"; then
  fail "dev image publication must be canonical-main push-only"
fi
# Runs of different commits never cancel or queue behind each other (#2892):
# each commit has its own group, so only a rerun of the same commit queues,
# while leaving the block out would cancel on every push. The selection's
# cancellation step is the only place one delivery stops another.
concurrency_block="$(sed -n '/^concurrency:$/,/^$/p' "$WORKFLOW")"
# shellcheck disable=SC2016 # Match the literal workflow expression.
[[ "$concurrency_block" == $'concurrency:\n  group: deploy-dev-${{ github.sha }}\n  cancel-in-progress: false' ]] ||
  fail "Deploy Dev runs of different commits cancel or queue behind each other"
if grep -qE '^permissions:|^enable-openid-connect:' "$WORKFLOW"; then
  fail "Dev delivery retains ignored permissions or workflow-wide OIDC"
fi
if grep -q "github.event_name == 'workflow_dispatch'" "$WORKFLOW"; then
  fail "dev job selection still includes a manual-dispatch bypass"
fi
if grep -q 'azure/setup-helm' "$WORKFLOW"; then
  fail "Deploy Dev still installs Helm"
fi
if [[ -e "$LEGACY_GITHUB_GATEWAY_WORKFLOW" ]]; then
  fail "GitHub still independently builds the gateway image"
fi
if grep -Eq 'CODEWIRE_(GHCR_PUBLISH|DEPLOY_SHA_DISPATCH)_ENABLED' "$WORKFLOW"; then
  fail "dev publication or dispatch retains a rollout flag"
fi

selection_job="$(sed -n '/^  deploy-selection:/,/^  build-service-images:/p' "$WORKFLOW")"
if grep -Eq 'OPENBAO_(ROLE|AUDIENCE)|secrets\.' <<<"$selection_job"; then
  fail "deploy selection receives a publisher or static credential"
fi
grep -Fq '          fetch-depth: 0' <<<"$selection_job" ||
  fail "deploy selection does not receive the complete cumulative history"
grep -Fq "scripts/ci/deploy/resolve-deployed-source.sh \"\$candidate\" \"\$GITHUB_SHA\"" \
  <<<"$selection_job" || fail "deploy selection does not resolve an exact-head candidate"
if grep -Fq 'CODEWIRE_DEPLOY_PROMOTION_TOKEN' <<<"$selection_job"; then
  fail "baseline resolver retains the retired static deploy credential"
fi
grep -Fq -- "--deployed-source-candidate \"\$RUNNER_TEMP/codewire-deployed-source-candidate.json\"" \
  <<<"$selection_job" || fail "planner is not bound to the resolved candidate"
grep -Fq -- "--target-base \"\$GITHUB_SHA\"" <<<"$selection_job" ||
  fail "planner target is not exact current main"
grep -Fq -- "--head \"\$GITHUB_SHA\"" <<<"$selection_job" ||
  fail "planner head is not exact current main"
grep -Fq -- "--trusted-policy \"\$GITHUB_SHA\"" <<<"$selection_job" ||
  fail "planner policy is not exact current main"
grep -Fq 'scripts/ci/plan/apply-deploy-plan.py' <<<"$selection_job" ||
  fail "deploy selection does not apply trusted runtime artifact facts"
if compgen -G "$ROOT/scripts/ci/select/select-deploy-*" >/dev/null \
  || compgen -G "$ROOT/scripts/ci/select/artifact-*" >/dev/null; then
  fail "legacy deployment classifier remains in the repository"
fi
select_step="$(sed -n '/      - name: Plan and select atomic Dev deployment/,/^  build-service-images:/p' \
  <<<"$selection_job")"
if grep -Fq 'secrets.' <<<"$select_step"; then
  fail "artifact classifier receives the private deploy credential"
fi
grep -Fq "if: \${{ always() }}" <<<"$selection_job" ||
  fail "untrusted deployed-source candidate is not cleaned up unconditionally"
grep -Fq "rm -f -- \"\$RUNNER_TEMP/codewire-deployed-source-candidate.json\"" \
  <<<"$selection_job" || fail "untrusted deployed-source candidate cleanup is missing"

# Invalid or unavailable Dev release metadata must fail fast in deploy-selection
# before any image build runs, because publish-runtime-images unconditionally
# requires require-dev-descent.sh to read valid Dev release metadata.
python3 - "$WORKFLOW" <<'PY' || fail "deploy-selection does not fail fast on invalid Dev release metadata"
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

jobs = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))["jobs"]
selection = jobs["deploy-selection"]
resolve_step = next(
    (s for s in selection["steps"] if s.get("name") == "Resolve untrusted deployed Dev source"),
    None,
)
assert resolve_step is not None and "run" in resolve_step, "resolve step missing"
resolve_script = resolve_step["run"]

# Downstream delivery jobs must not run when deploy-selection fails.
for name in ("dev-delivery-turn", "build-service-images", "build-daemon-image", "publish-runtime-images"):
    job = jobs[name]
    assert "deploy-selection" in job["needs"], (name, job["needs"])
    assert "always()" not in str(job.get("if", "")), (name, job.get("if"))
for name in (
    "build-egress-image",
    "build-kvm-device-plugin-image",
    "build-metal-worker-image",
    "build-trustee-custody-image",
    "build-pod-runtime-image",
    "prepare-workspace-disk-inputs",
):
    job = jobs[name]
    assert "needs.deploy-selection.result == 'success'" in str(job.get("if", "")), (name, job.get("if"))

head_sha = "1" * 40
dev_sha = "2" * 40

with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    stub_dir = work / "scripts" / "ci" / "deploy"
    stub_dir.mkdir(parents=True)
    runner_temp = work / "runner-temp"
    runner_temp.mkdir()
    stub = stub_dir / "resolve-deployed-source.sh"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'printf "%s\\n" "$FAKE_CANDIDATE_JSON" >"$1"\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)

    def run_step(candidate_json: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["RUNNER_TEMP"] = str(runner_temp)
        env["GITHUB_SHA"] = head_sha
        env["FAKE_CANDIDATE_JSON"] = candidate_json
        return subprocess.run(
            ["bash", "-c", resolve_script],
            cwd=work,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    for reason in ("manifest_invalid", "api_http_500", "oidc_unavailable"):
        res = run_step(f'{{"retrieval":{{"valid":false,"reasons":["{reason}"]}},"source":{{}}}}')
        assert res.returncode != 0, f"{reason} should fail deploy-selection"
        assert "::error::" in res.stderr and reason in res.stderr, (reason, res.stderr)

    zero_sha = run_step(
        f'{{"retrieval":{{"valid":true,"reasons":[]}},"source":{{"repository":"codewire/codewire","sha":"{"0" * 40}"}}}}'
    )
    assert zero_sha.returncode != 0, "all-zero source sha should fail deploy-selection"

    valid = run_step(
        f'{{"retrieval":{{"valid":true,"reasons":[]}},"source":{{"repository":"codewire/codewire","sha":"{dev_sha}"}}}}'
    )
    assert valid.returncode == 0, f"valid candidate should pass deploy-selection: {valid.stderr}"
PY
# Reruns are no recovery path and red CI is fixed forward (#2892): the
# superseded-delivery stop, its 45-minute rule and the ancestor delivery are
# gone, and with them the stale claim that deliveries queue one at a time.
for retired in 'delivery-superseded' 'baseline_committed_at' 'COMMITTED_AT' 'deployed-age' \
    'merge-base --is-ancestor' 'queue one at a time' 'outputs.stopped' \
    'start-check' 'publish-check' 'Skip a superseded commit' 'steps.canonical' \
    'outputs.superseded' 'require-main-head' 'cancel-in-progress: true'; do
  if grep -Fq -- "$retired" "$WORKFLOW"; then
    fail "Deploy Dev retains the retired superseded-delivery path: $retired"
  fi
done
[[ ! -e "$ROOT/scripts/ci/deploy/delivery-superseded.sh" && ! -e "$ROOT/scripts/ci/tests/test-delivery-superseded.sh" ]] ||
  fail "the retired superseded-delivery stop remains in the repository"
[[ ! -e "$ROOT/scripts/ci/deploy/require-main-head.sh" ]] ||
  fail "the retired main-head check remains in the repository"

[[ ! -e "$ROOT/scripts/ci/deploy/cancel-superseded-deliveries.py" ]] ||
  fail "the retired superseded-delivery cancellation remains in the repository"

# One delivery in flight at a time; the newest waits and a newer commit
# replaces it (owner, 2026-11-10, #4071). The contract of that decision is
# test-wait-for-dev-delivery-turn.py. Here: its job sits between selection and
# every build and the publish job, which run only on its "go".
python3 - "$WORKFLOW" <<'PY' || fail "the Dev delivery turn does not gate the builds and the publish job"
import sys

import yaml

jobs = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))["jobs"]
turn = jobs["dev-delivery-turn"]
assert turn["needs"] == ["deploy-selection"], turn["needs"]
assert "deploy_dev == 'true'" in turn["if"], turn["if"]
assert any("scripts/ci/deploy/wait-for-dev-delivery-turn.py" in str(step.get("run", "")) for step in turn["steps"])
for name in ("build-service-images", "build-daemon-image", "publish-runtime-images", "scan-runtime-images-os"):
    job = jobs[name]
    assert "dev-delivery-turn" in job["needs"], (name, job["needs"])
    assert "needs.dev-delivery-turn.outputs.turn == 'go'" in job["if"], (name, job["if"])
# Regression guard: scan-runtime-images-os overlaps publish-runtime-images right
# after build-service-images and build-daemon-image finish, while
# publish-release-manifest waits on both before publishing :fp-* tags.
os_scan = jobs["scan-runtime-images-os"]
assert "build-service-images" in os_scan["needs"] and "build-daemon-image" in os_scan["needs"], os_scan["needs"]
assert "publish-runtime-images" not in os_scan["needs"], "scan-runtime-images-os must not serialize behind publish-runtime-images"
assert not any("Publish the runtime image fingerprint tags" == step.get("name") for step in os_scan["steps"])
manifest_job = jobs["publish-release-manifest"]
assert "publish-runtime-images" in manifest_job["needs"] and "scan-runtime-images-os" in manifest_job["needs"], manifest_job["needs"]
assert any("Publish the runtime image fingerprint tags" == step.get("name") for step in manifest_job["steps"])
steps = jobs["deploy-selection"]["steps"]
assert not any("cancel" in str(step.get("run", "")) for step in steps), "selection still cancels runs"
# A run that waited too long defers (#4476): its marker job runs only then, and
# the delivery that had the turn hands it on however it ended, on the light
# runner with the job token alone.
light = "${{ vars.CODEWIRE_CI_RUNNER_UNTRUSTED_LIGHT || 'unset-CODEWIRE_CI_RUNNER_UNTRUSTED_LIGHT' }}"
deferred = jobs["dev-delivery-deferred"]
assert deferred["name"] == "Deferred to the delivery in flight", deferred["name"]
assert "needs.dev-delivery-turn.outputs.turn == 'deferred'" in deferred["if"], deferred["if"]
assert all("run" in step and "uses" not in step for step in deferred["steps"]), "the deferred marker runs more than a line"
hand_on = jobs["dev-delivery-hand-on"]
assert set(hand_on["needs"]) == {
    "deploy-selection",
    "dev-delivery-turn",
    "build-service-images",
    "build-daemon-image",
    "publish-runtime-images",
    "build-egress-image",
    "build-kvm-device-plugin-image",
    "build-metal-worker-image",
    "build-trustee-custody-image",
    "build-pod-runtime-image",
    "publish-release-manifest",
}, hand_on["needs"]
assert hand_on["if"].startswith("${{ always() && ") and "needs.dev-delivery-turn.outputs.turn == 'go'" in hand_on["if"]
for job in (deferred, hand_on):
    assert job["runs-on"] == light and not job.get("enable-openid-connect"), job["name"]
hand_on_runs = [step for step in hand_on["steps"] if "run" in step]
assert [step["run"] for step in hand_on_runs] == [
    "python3 -I -B scripts/ci/deploy/wait-for-dev-delivery-turn.py --hand-on"], hand_on_runs
assert set(hand_on_runs[0]["env"]) == {"GITEA_TOKEN"}, hand_on_runs[0]["env"]
PY
# The only run cancellations anywhere are the pull request fail-fast
# watcher's, which cancels only after another job has failed: no job cancels
# its own run (#3119 A17; infra#1632), and no Dev delivery is cancelled.
cancel_users="$(grep -rE '/actions/runs/[^ ]*/cancel' "$ROOT/.gitea/workflows" "$ROOT/scripts" |
  grep -v '/tests/' | cut -d: -f1 | sed "s|^$ROOT/||" | sort -u)"
[[ "$cancel_users" == 'scripts/ci/select/fail-fast-watch.py' ]] ||
  fail "a run is cancelled outside fail-fast-watch.py: $cancel_users"

# The runtime set builds in two protected halves, joined by one publishing job.
service_job="$(sed -n '/^  build-service-images:/,/^  build-daemon-image:/p' "$WORKFLOW")"
daemon_job="$(sed -n '/^  build-daemon-image:/,/^  publish-runtime-images:/p' "$WORKFLOW")"
# Both halves run in ordinary protected jobs and build on the trusted BuildKit
# builder; nothing selects a metal slot. Only the owner's per-commit recovery
# variable builds them in the job.
for half in "$service_job" "$daemon_job"; do
  grep -Fxq "      CODEWIRE_IN_JOB_BUILD: \${{ vars.CODEWIRE_IN_JOB_BUILD_SHA == github.sha && '1' || '0' }}" <<<"$half" ||
    fail "a runtime image build lacks the owner's exact-commit recovery switch"
done
# shellcheck disable=SC2016 # Match the literal workflow expression.
grep -Fxq "          CODEWIRE_RUNTIME_PROTO_PRIMER: \${{ needs.deploy-selection.outputs.proto_primer_needed == 'false' && '0' || '1' }}" <<<"$service_job" ||
  fail 'build-service-images does not wire proto_primer_needed to CODEWIRE_RUNTIME_PROTO_PRIMER'
# shellcheck disable=SC2016 # Match the literal workflow expression.
grep -Fq '      proto_primer_needed: ${{ steps.select.outputs.proto_primer_needed }}' "$WORKFLOW" ||
  fail 'deploy-selection does not export proto_primer_needed'
publish_job="$(sed -n '/^  publish-runtime-images:/,/^  # The public GHCR mirror is best effort/p' "$WORKFLOW")"
mirror_job="$(sed -n '/^  mirror-runtime-images-ghcr:/,/^  # The OS-package scan of each built runtime digest/p' "$WORKFLOW")"
scan_job="$(sed -n '/^  scan-runtime-images-os:/,/^  # cw-egress is built and signed here/p' "$WORKFLOW")"
egress_build_job="$(sed -n '/^  build-egress-image:/,/^  sign-egress-image:/p' "$WORKFLOW")"
egress_sign_job="$(sed -n '/^  sign-egress-image:/,/^  build-kvm-device-plugin-image:/p' "$WORKFLOW")"
plugin_build_job="$(sed -n '/^  build-kvm-device-plugin-image:/,/^  sign-kvm-device-plugin-image:/p' "$WORKFLOW")"
plugin_sign_job="$(sed -n '/^  sign-kvm-device-plugin-image:/,/^  build-metal-worker-image:/p' "$WORKFLOW")"
metal_worker_build_job="$(sed -n '/^  build-metal-worker-image:/,/^  sign-metal-worker-image:/p' "$WORKFLOW")"
metal_worker_sign_job="$(sed -n '/^  sign-metal-worker-image:/,/^  build-trustee-custody-image:/p' "$WORKFLOW")"
trustee_custody_build_job="$(sed -n '/^  build-trustee-custody-image:/,/^  sign-trustee-custody-image:/p' "$WORKFLOW")"
trustee_custody_sign_job="$(sed -n '/^  sign-trustee-custody-image:/,/^  build-pod-runtime-image:/p' "$WORKFLOW")"
pod_build_job="$(sed -n '/^  build-pod-runtime-image:/,/^  sign-pod-runtime-image:/p' "$WORKFLOW")"
pod_sign_job="$(sed -n '/^  sign-pod-runtime-image:/,/^  prepare-workspace-disk-inputs:/p' "$WORKFLOW")"
disk_inputs_job="$(sed -n '/^  prepare-workspace-disk-inputs:/,/^  build-workspace-disk:/p' "$WORKFLOW")"
disk_build_job="$(sed -n '/^  build-workspace-disk:/,/^  publish-workspace-disk:/p' "$WORKFLOW")"
disk_publish_job="$(sed -n '/^  publish-workspace-disk:/,/^  sign-workspace-disk:/p' "$WORKFLOW")"
disk_sign_job="$(sed -n '/^  sign-workspace-disk:/,/^  publish-release-manifest:/p' "$WORKFLOW")"
manifest_publish_job="$(sed -n '/^  publish-release-manifest:/,/^  dev-delivery-deferred:/p' "$WORKFLOW")"

assert_build_half() {
  local half="$1" job="$2"
  shift 2
  # The push path builds and pushes by digest, unsigned (#2892).
  if grep -Eq 'OPENBAO_GHCR_|publish-image-to-|sign-runtime-image-set|dispatch-deploy-dev|main-ci-verdict|require-dev-descent|cancel-superseded|cosign|CODEWIRE_MAIN_CI_RUN' <<<"$job"; then
    fail "$half half publishes, signs, dispatches or reads main CI outside the publishing job"
  fi
  # The shared protected compiler cache is best effort: the selector's step
  # output admits exactly r2 or the job-local fallback, and nothing else.
  # shellcheck disable=SC2016 # Match the literal workflow expression.
  grep -Fxq "          CODEWIRE_SCCACHE_MODE: \${{ steps.compiler-cache.outputs.mode == 'r2' && 'r2' || 'local' }}" \
    <<<"$job" ||
    fail "$half half does not select the shared protected compiler cache with a local fallback"
  [[ "$(grep -Fc 'CODEWIRE_SCCACHE_MODE:' <<<"$job")" -eq 1 ]] ||
    fail "$half half fixes its compiler-cache mode outside the fail-open selector"
  # shellcheck disable=SC2016 # Match the literal workflow expression.
  grep -Fq '          SCCACHE_BUCKET: ${{ vars.CODEWIRE_CI_SCCACHE_BUCKET_PROTECTED }}' <<<"$job" ||
    fail "$half half does not use the dedicated protected cache bucket"
  grep -Fq '          CODEWIRE_SCCACHE_PREFIX: protected/codewire/v1' <<<"$job" ||
    fail "$half half does not stay below the protected cache prefix"
  # shellcheck disable=SC2016 # Match the literal workflow environment.
  grep -Fq '          CODEWIRE_SCCACHE_CREDENTIALS_FILE: ${{ runner.temp }}/codewire-sccache-r2-protected.aws' \
    <<<"$job" ||
    fail "$half half does not receive its private cache credential file"
  # shellcheck disable=SC2016 # Match the literal workflow command.
  grep -Fq '            "$RUNNER_TEMP/codewire-sccache-r2-protected.aws"' <<<"$job" ||
    fail "$half half does not keep its cache credential below RUNNER_TEMP"
  grep -Fq '          scripts/ci/setup/select-protected-rust-cache.sh \' <<<"$job" ||
    fail "$half half does not fetch its job-scoped cache credential through the fail-open selector"
  if grep -Fq 'scripts/ci/setup/fetch-openbao-sccache-r2-protected-credentials.sh' <<<"$job"; then
    fail "$half half fetches its cache credential outside the fail-open selector"
  fi
  # shellcheck disable=SC2016 # Match the literal workflow expression.
  awk '
    /^      - name: / { capture = ($0 == "      - name: Remove the protected R2 compiler-cache credential") }
    capture { print }
  ' <<<"$job" | grep -Fxq '        if: ${{ always() }}' ||
    fail "$half half does not remove its cache credential unconditionally"
  # shellcheck disable=SC2016 # Match the literal workflow command.
  grep -Fq 'shred -u -- "$RUNNER_TEMP/codewire-sccache-r2-protected.aws"' <<<"$job" ||
    fail "$half half does not remove its cache credential"
  if grep -Fq 'scripts/ci/setup/fetch-openbao-sccache-r2-credentials.sh' <<<"$job" \
      || grep -Fq 'CODEWIRE_CI_SCCACHE_BUCKET_UNTRUSTED' <<<"$job"; then
    fail "$half half consumes the untrusted cache"
  fi
  grep -Fq "          CODEWIRE_RUNTIME_CARRY_FORWARD: '1'" <<<"$job" ||
    fail "$half half must enable verified runtime carry-forward (#2353)"
  if grep -Fq "          CODEWIRE_RUNTIME_CARRY_FORWARD: '0'" <<<"$job"; then
    fail "$half half must not disable verified runtime carry-forward"
  fi
  # shellcheck disable=SC2016 # Match the literal workflow expression.
  grep -Fq '          CODEWIRE_DEPLOY_BASELINE_SHA: ${{ needs.deploy-selection.outputs.baseline_sha }}' \
    <<<"$job" || fail "$half half does not receive the planner-certified deployed baseline"
  if grep -Fq 'scripts/ci/verify/kind-e2e.sh' <<<"$job"; then
    fail "$half half duplicates the locally required Kind gate"
  fi
  local family upper
  for family in dashboard derp daemon services mesh; do
    upper="$(tr 'a-z' 'A-Z' <<<"$family")"
    if [[ " $* " != *" $family "* ]] &&
        grep -Eq "CODEWIRE_IMAGE_STATE_${upper}|${family}_(candidate_ref|built_from)" <<<"$job"; then
      fail "$half half builds or reports the $family image of the other half"
    fi
  done
}
assert_build_half services "$service_job" dashboard derp services mesh
assert_build_half daemon "$daemon_job" daemon

# The publisher takes every digest from this run's build-job outputs only.
if grep -Eq 'steps\.build\.outputs|imagetools inspect|build-push-runtime-images|build-push-image' <<<"$publish_job"; then
  fail "publication resolves or rebuilds a candidate instead of taking its build job's digest"
fi
# Dev runs only commits whose main CI passed (#2892). The publisher reads main
# CI's verdict for this exact commit first; only a verified verdict publishes,
# and only while the commit moves Dev forward does it sign and, checked again,
# dispatch. Each step's condition reads the step before it, which
# test-ci-workflow-structure.py proves comes first.
step_of_job() {
  awk -v name="      - name: $2" '
    /^      - / { capture = ($0 == name) }
    capture { print }
  ' <<<"$1"
}
verdict_step="$(step_of_job "$publish_job" "Read main CI's verdict for this commit")"
# shellcheck disable=SC2016 # Match the literal workflow expression.
grep -Fxq '          GITEA_TOKEN: ${{ github.token }}' <<<"$verdict_step" ||
  fail "the verdict is not read with the read-only job token"
grep -Fq 'python3 -I -B scripts/ci/plan/main-ci-verdict.py check' <<<"$verdict_step" ||
  fail "the verdict is not read through the shared predicate"
# shellcheck disable=SC2016 # Match the literal workflow command.
grep -Fq -- '--sha "$GITHUB_SHA" --tree "$(git rev-parse "$GITHUB_SHA^{tree}")" --github-output' <<<"$verdict_step" ||
  fail "the verdict is not read for this run's exact commit and tree"
if grep -Eq '^        if:' <<<"$verdict_step"; then
  fail "the verdict is not read on every publish run"
fi
assert_step_if() {
  local step="$1" condition="$2" block
  block="$(step_of_job "$publish_job" "$step")"
  [[ -n "$block" ]] || fail "publication lacks the step: $step"
  grep -Fxq "        if: \${{ $condition }}" <<<"$block" ||
    fail "the step '$step' does not run only when $condition"
}
assert_step_if 'Publish the complete runtime set to Harbor without rebuilding' "steps.verdict.outputs.verified == 'true'"
assert_step_if 'Require this commit to move Dev forward before signing' "steps.verdict.outputs.verified == 'true'"
assert_step_if 'Sign the exact runtime set' "steps.descent-before-signing.outputs.deliver == 'true'"
grep -Fxq "    if: \${{ needs.publish-runtime-images.outputs.signed == 'true' }}" <<<"$mirror_job" ||
  fail "mirror-runtime-images-ghcr does not gate on publish-runtime-images.outputs.signed == 'true'"
grep -Fxq "    if: \${{ needs.deploy-selection.outputs.deploy_dev == 'true' && needs.dev-delivery-turn.outputs.turn == 'go' }}" <<<"$scan_job" ||
  fail "scan-runtime-images-os does not gate on deploy_dev and dev-delivery-turn"
grep -Fxq "        if: \${{ steps.ghcr-mirror.outcome == 'success' }}" \
  <<<"$(step_of_job "$mirror_job" 'Sign the GHCR mirror without gating delivery')" ||
  fail "the step 'Sign the GHCR mirror without gating delivery' does not run only when steps.ghcr-mirror.outcome == 'success'"
grep -Fxq '        run: scripts/ci/deploy/require-dev-descent.sh signing' \
  <<<"$(step_of_job "$publish_job" 'Require this commit to move Dev forward before signing')" ||
  fail "the descent check before signing is not the shared descent check"
grep -Fxq '        run: scripts/ci/deploy/require-dev-descent.sh dispatching' \
  <<<"$(step_of_job "$manifest_publish_job" 'Require this commit to move Dev forward before dispatch')" ||
  fail "the descent check before dispatch is not the shared descent check"
# The descent checks need main's history, not one commit.
[[ "$(sed -n '/^    steps:$/,/^      # Main CI/p' <<<"$publish_job" | grep -Fxc '          fetch-depth: 0')" -eq 1 ]] ||
  fail "publication checks Dev descent without main's history"
# shellcheck disable=SC2016 # Match the literal workflow expression.
grep -Fxq '          CODEWIRE_MAIN_CI_RUN: ${{ steps.verdict.outputs.ci_run }}' \
  <<<"$(step_of_job "$publish_job" 'Sign the exact runtime set')" ||
  fail "the step 'Sign the exact runtime set' does not sign with the verifying main CI run"
# shellcheck disable=SC2016 # Match the literal workflow expression.
grep -Fxq '          CODEWIRE_MAIN_CI_RUN: ${{ needs.publish-runtime-images.outputs.ci_run }}' \
  <<<"$(step_of_job "$mirror_job" 'Sign the GHCR mirror without gating delivery')" ||
  fail "the step 'Sign the GHCR mirror without gating delivery' does not sign with the verifying main CI run"
# Signing happens only in publish-runtime-images (Harbor set), mirror-runtime-images-ghcr
# (GHCR mirror), scan-runtime-images-os (--os-scan-pass), and the single-image sign jobs
# checked below: no other job of any workflow signs a runtime image.
[[ "$(grep -Fc 'sign-runtime-image-set.sh' <<<"$publish_job")" -eq 1 ]] ||
  fail "publish-runtime-images should sign only the Harbor runtime set"
[[ "$(grep -Fc 'sign-runtime-image-set.sh' <<<"$mirror_job")" -eq 1 ]] ||
  fail "mirror-runtime-images-ghcr should sign only the GHCR mirror"
[[ "$(grep -Fc 'sign-runtime-image-set.sh' <<<"$scan_job")" -eq 1 ]] ||
  fail "scan-runtime-images-os should sign only --os-scan-pass attestations"
while IFS= read -r -d '' other_workflow; do
  [[ "$other_workflow" == "$WORKFLOW" ]] && continue
  if grep -Fq 'sign-runtime-image-set.sh' "$other_workflow"; then
    fail "${other_workflow#"$ROOT/"} signs a runtime set; only Deploy Dev's publish job may"
  fi
done < <(find "$ROOT/.gitea/workflows" -type f -name '*.yaml' -print0)
# Main-CI rerun calls: this job, from CI's final push-on-main job; the
# cw-egress pin proposal trigger after sign-egress-image publishes the fp- tag;
# the Dev delivery handover, which reruns the turn job of the newest delivery
# that deferred (#4476); and a main push run's fail-fast watcher, which reruns
# a test job's first failure once (fail-fast-watch.py; owner, 2026-10-25).
rerun_users="$(grep -rlE '/actions/jobs/[^ ]*/rerun|actions/jobs/\{job_id\}/rerun|actions/jobs/\{job\[.id.\]\}/rerun' \
  "$ROOT/.gitea/workflows" "$ROOT/scripts" | grep -v '/tests/' | sed "s|^$ROOT/||" | sort)"
[[ "$rerun_users" == $'scripts/ci/deploy/rerun-dev-publish.py\nscripts/ci/deploy/rerun-egress-pin-propose.py\nscripts/ci/deploy/wait-for-dev-delivery-turn.py\nscripts/ci/select/fail-fast-watch.py' ]] ||
  fail "a job rerun is requested outside rerun-dev-publish.py, rerun-egress-pin-propose.py, the Dev delivery handover and fail-fast-watch.py: $rerun_users"

# Execute the shared descent check in a scratch copy beside a stub resolver,
# on a real history A-B-C (#2892). Old rule: only main's head delivered, so
# a verified B behind C signed nothing and steady merges starved Dev. New
# rule: B delivers while Dev runs A, even though main is now C; B signs
# nothing once Dev runs B or C; an unreadable or unknown Dev source fails
# closed.
descent_check="$ROOT/scripts/ci/deploy/require-dev-descent.sh"
bash -n "$descent_check"
[[ -x "$descent_check" ]] || fail "the descent check is not executable"
descent_root="$(mktemp -d)"
trap 'rm -rf -- "$descent_root"' EXIT
mkdir -p "$descent_root/bin/scripts/ci/deploy" "$descent_root/repo"
cp "$descent_check" "$descent_root/bin/scripts/ci/deploy/"
cat >"$descent_root/bin/scripts/ci/deploy/resolve-deployed-source.sh" <<'RESOLVER'
#!/usr/bin/env bash
# Stub: write the candidate resolve-deployed-source.sh would, from FAKE_DEV_SHA.
set -euo pipefail
[[ $# -eq 2 ]] || exit 2
if [[ -z "${FAKE_DEV_SHA:-}" ]]; then
  printf '{"retrieval":{"valid":false,"reasons":["api_unavailable"]},"source":{}}\n' >"$1"
else
  printf '{"retrieval":{"valid":true,"reasons":[]},"source":{"repository":"codewire/codewire","sha":"%s"}}\n' \
    "$FAKE_DEV_SHA" >"$1"
fi
RESOLVER
chmod +x "$descent_root/bin/scripts/ci/deploy/resolve-deployed-source.sh"
git -C "$descent_root/repo" init -q
for commit in A B C; do
  git -C "$descent_root/repo" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
    commit -q --allow-empty -m "$commit"
done
sha_a="$(git -C "$descent_root/repo" rev-parse HEAD~2)"
sha_b="$(git -C "$descent_root/repo" rev-parse HEAD~1)"
sha_c="$(git -C "$descent_root/repo" rev-parse HEAD)"
# main is C, on an origin the check reads with ls-remote. A stranded commit
# (what a history rewrite leaves Dev on) shares no history with main.
git init -q --bare "$descent_root/origin.git"
git -C "$descent_root/repo" remote add origin "$descent_root/origin.git"
git -C "$descent_root/repo" push -q origin HEAD:refs/heads/main
stranded="$(printf 'stranded by a history rewrite\n' |
  git -C "$descent_root/repo" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
    commit-tree "$(git -C "$descent_root/repo" rev-parse 'HEAD^{tree}')")"
descent_case() {
  local purpose="$1" dev="$2" output log
  output="$(mktemp)"
  log="$(mktemp)"
  if (cd "${DESCENT_REPO:-$descent_root/repo}" && env FAKE_DEV_SHA="$dev" GITHUB_SHA="$sha_b" GITHUB_OUTPUT="$output" \
      "$descent_root/bin/scripts/ci/deploy/require-dev-descent.sh" "$purpose") >"$log" 2>&1; then
    printf '%s|%s\n' "$(cat "$output")" "$(cat "$log")"
  else
    printf 'failed|%s\n' "$(cat "$log")"
  fi
  rm -f -- "$output" "$log"
}
for purpose in signing dispatching; do
  result="$(descent_case "$purpose" "$sha_a")"
  [[ "$result" == "deliver=true|descent check before $purpose: $sha_b descends from Dev's source $sha_a" ]] ||
    fail "a verified commit behind main's head did not move Dev forward before $purpose: $result"
  result="$(descent_case "$purpose" "$sha_b")"
  [[ "$result" == "deliver=false|descent check before $purpose: Dev already runs $sha_b; $purpose nothing" ]] ||
    fail "the commit Dev already runs was delivered again before $purpose: $result"
  result="$(descent_case "$purpose" "$sha_c")"
  [[ "$result" == "deliver=false|descent check before $purpose: Dev runs $sha_c, which $sha_b does not move forward; $purpose nothing, Dev never moves backwards" ]] ||
    fail "a commit behind Dev's source was delivered before $purpose: $result"
  [[ "$(descent_case "$purpose" '')" == failed* ]] ||
    fail "an unreadable Dev source did not fail closed before $purpose"
  [[ "$(descent_case "$purpose" not-a-commit)" == failed* ]] ||
    fail "a malformed Dev source did not fail closed before $purpose"
  # A Dev source off main's history (stranded, or missing from main's full
  # history) cannot be descended from: the verified commit goes on, loudly,
  # and promote-dev's forward-only check decides. Old behaviour: nothing ever
  # signed again after a history rewrite.
  for off_history in "$stranded" 4444444444444444444444444444444444444444; do
    result="$(descent_case "$purpose" "$off_history")"
    [[ "$result" == "deliver=true|::warning::descent check before $purpose: Dev's source $off_history is not in main's history (a history rewrite stranded it); $purpose $sha_b anyway, and promote-dev's forward-only check decides whether Dev moves" ]] ||
      fail "a Dev source off main's history blocked delivery before $purpose: $result"
  done
done
# --allow-current lets release-manifest publication sign the exact commit Dev
# already runs (SHA == DEV_SHA) while still refusing commits strictly behind Dev.
allow_current_case() {
  local purpose="$1" dev="$2" output log
  output="$(mktemp)"
  log="$(mktemp)"
  if (cd "$descent_root/repo" && env FAKE_DEV_SHA="$dev" GITHUB_SHA="$sha_b" GITHUB_OUTPUT="$output" \
      "$descent_root/bin/scripts/ci/deploy/require-dev-descent.sh" --allow-current "$purpose") >"$log" 2>&1; then
    printf '%s|%s\n' "$(cat "$output")" "$(cat "$log")"
  else
    printf 'failed|%s\n' "$(cat "$log")"
  fi
  rm -f -- "$output" "$log"
}
result="$(allow_current_case signing "$sha_b")"
[[ "$result" == "deliver=true|descent check before signing: Dev already runs $sha_b; signing current Dev source" ]] ||
  fail "--allow-current did not permit signing the exact commit Dev already runs: $result"
result="$(allow_current_case signing "$sha_c")"
[[ "$result" == "deliver=false|descent check before signing: Dev runs $sha_c, which $sha_b does not move forward; signing nothing, Dev never moves backwards" ]] ||
  fail "--allow-current permitted a commit strictly behind Dev: $result"
result="$(allow_current_case signing "$sha_a")"
[[ "$result" == "deliver=true|descent check before signing: $sha_b descends from Dev's source $sha_a" ]] ||
  fail "--allow-current did not permit a descendant of Dev: $result"

# An unreadable main fails closed.
git -C "$descent_root/repo" remote set-url origin "$descent_root/missing.git"
[[ "$(descent_case signing "$stranded")" == failed* ]] ||
  fail "an unreadable main did not fail closed"
git -C "$descent_root/repo" remote set-url origin "$descent_root/origin.git"
if (cd "$descent_root/repo" && FAKE_DEV_SHA="$sha_a" GITHUB_SHA="$sha_b" GITHUB_OUTPUT=/dev/null \
    "$descent_root/bin/scripts/ci/deploy/require-dev-descent.sh" publishing) >/dev/null 2>&1; then
  fail "the descent check accepted an unknown purpose"
fi

# Main moves after the job's checkout (Deploy Dev run 25510): the check
# fetches main and judges descent against the head it just read. Old
# behaviour: "main's head D is not in this checkout", and the delivery failed.
# Each case runs in its own checkout, cloned while main was C; main is then D.
stale_checkouts=()
for _ in 1 2 3 4 5 6; do
  checkout="$(mktemp -d "$descent_root/checkout.XXXXXX")"
  git clone -q --no-local -b main "$descent_root/origin.git" "$checkout"
  stale_checkouts+=("$checkout")
done
git clone -q --no-local -b main "$descent_root/origin.git" "$descent_root/ahead"
git -C "$descent_root/ahead" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
  commit -q --allow-empty -m D
git -C "$descent_root/ahead" push -q origin HEAD:refs/heads/main
sha_d="$(git -C "$descent_root/ahead" rev-parse HEAD)"
[[ "$(git -C "$descent_root/ahead" rev-parse HEAD^)" == "$sha_c" ]] ||
  fail "main's new head does not follow C"
git -C "${stale_checkouts[0]}" cat-file -e "${sha_d}^{commit}" 2>/dev/null &&
  fail "the stale checkout already has main's new head"
next=0
for purpose in signing dispatching; do
  checkout="${stale_checkouts[next]}"
  next=$((next + 1))
  result="$(DESCENT_REPO="$checkout" descent_case "$purpose" "$sha_a")"
  [[ "$result" == "deliver=true|descent check before $purpose: $sha_b descends from Dev's source $sha_a" ]] ||
    fail "main moving after the checkout blocked a verified commit before $purpose: $result"
  git -C "$checkout" cat-file -e "${sha_d}^{commit}" 2>/dev/null ||
    fail "the check did not fetch main's new head before $purpose"
  # Dev already runs the new head: only the fetched history shows that B is
  # behind it, not stranded.
  checkout="${stale_checkouts[next]}"
  next=$((next + 1))
  result="$(DESCENT_REPO="$checkout" descent_case "$purpose" "$sha_d")"
  [[ "$result" == "deliver=false|descent check before $purpose: Dev runs $sha_d, which $sha_b does not move forward; $purpose nothing, Dev never moves backwards" ]] ||
    fail "a commit behind main's new head on Dev was delivered before $purpose: $result"
done
# A fetch that fails, or that still leaves main's head absent (main rewritten
# between reading and fetching it), fails closed and says which.
real_git="$(command -v git)"
mkdir -p "$descent_root/shim"
cat >"$descent_root/shim/git" <<SHIM
#!/usr/bin/env bash
# Stub: a fetch that fails, or one that succeeds and brings nothing.
if [[ "\${1:-}" == fetch ]]; then
  [[ "\${FAKE_GIT_FETCH:-}" == noop ]] && exit 0
  echo 'fatal: unable to access origin' >&2
  exit 128
fi
exec "$real_git" "\$@"
SHIM
chmod +x "$descent_root/shim/git"
result="$(PATH="$descent_root/shim:$PATH" FAKE_GIT_FETCH=fail DESCENT_REPO="${stale_checkouts[4]}" \
  descent_case signing "$sha_a")"
[[ "$result" == failed* && "$result" == *"::error::main's head $sha_d is not in this checkout and fetching main failed; signing nothing"* ]] ||
  fail "a failed fetch of main did not fail closed with its reason: $result"
result="$(PATH="$descent_root/shim:$PATH" FAKE_GIT_FETCH=noop DESCENT_REPO="${stale_checkouts[5]}" \
  descent_case signing "$sha_a")"
[[ "$result" == "failed|::error::main's head $sha_d is still not in this checkout after fetching main; signing nothing" ]] ||
  fail "main's head missing after a fetch did not fail closed with its reason: $result"

[[ "$(grep -Fc 'scripts/ci/images/sign-runtime-image-set.sh' <<<"$publish_job")" -eq 1 &&
   "$(grep -Fc 'scripts/ci/images/sign-runtime-image-set.sh' <<<"$mirror_job")" -eq 1 &&
   "$(grep -Fc 'scripts/ci/images/sign-runtime-image-set.sh' <<<"$scan_job")" -eq 1 ]] ||
  fail "runtime workflow does not sign the Harbor set, GHCR mirror, and OS-scan pass exactly once each"
[[ "$(grep -Fc '          CODEWIRE_DEPLOY_BASELINE_SHA:' <<<"$publish_job")" -eq 1 &&
   "$(grep -Fc '          CODEWIRE_DEPLOY_BASELINE_SHA:' <<<"$mirror_job")" -eq 1 ]] ||
  fail "certified deployed baseline does not reach both signing steps"
grep -Fq 'CODEWIRE_MAIN_CI_RUN' "$RUNTIME_SIGNER" ||
  fail "runtime signer does not require main CI's verifying run"

bash -n "$RUNTIME_BUILDER"
[[ -x "$RUNTIME_BUILDER" ]] || fail "runtime image-set builder is not executable"
grep -Fq 'Protected runtime builds may use only the protected R2 compiler-cache prefix' \
  "$RUNTIME_BUILDER" || fail "protected runtime build does not confine the shared cache to its protected prefix"
grep -Fq 'Protected runtime builds may use only job-local, disabled, or protected-prefix R2 sccache' \
  "$RUNTIME_BUILDER" || fail "protected runtime build does not reject unknown compiler-cache modes"
grep -Fq 'Protected runtime builds may use only the protected R2 compiler-cache bucket' \
  "$RUNTIME_BUILDER" || fail "protected runtime build does not confine the shared cache to its protected bucket"

grep -Fq 'OPENBAO_GHCR_ROLE: codewire-source-dev-publisher' \
  <<<"$mirror_job" || fail "GHCR mirror job lacks its exact OpenBao GHCR role"
if grep -Fq 'GHCR_PUBLISH_USERNAME:' "$WORKFLOW"; then
  fail "runtime publisher retains a split Forgejo GHCR username"
fi
# shellcheck disable=SC2016
grep -Fq -- '--runtime-bundle "$bundle"' <<<"$publish_job" ||
  fail "runtime publisher does not consume the validated bundle"
grep -Fq 'scripts/ci/images/publish-image-to-harbor.sh --pinned-defaults' <<<"$publish_job" ||
  fail "runtime publisher does not keep the compiled-in default digests in Harbor"
if grep -Fq 'outputs.source_sha' <<<"$publish_job"; then
  fail "runtime publisher duplicates the immutable workflow source through job outputs"
fi
validation_line="$(grep -n 'scripts/ci/images/image-bundle.py create' <<<"$publish_job" | cut -d: -f1)"
first_copy_line="$(grep -n 'scripts/ci/images/publish-image-to-harbor.sh' <<<"$publish_job" | head -1 | cut -d: -f1)"
[[ -n "$validation_line" && -n "$first_copy_line" && "$validation_line" -lt "$first_copy_line" ]] ||
  fail "complete runtime bundle validation does not precede Harbor copies"
# The GHCR mirror must never gate delivery: it runs in its own post-dispatch
# job and both mirror steps continue on error.
mirror_steps="$(awk '
  /^      - name: / { capture = ($0 ~ /GHCR/) }
  capture { print }
' <<<"$mirror_job")"
[[ "$(grep -c '^      - name: ' <<<"$mirror_steps")" -ge 1 &&
   "$(grep -c '^      - name: ' <<<"$mirror_steps")" -eq "$(grep -c '^        continue-on-error: true$' <<<"$mirror_steps")" ]] ||
  fail "a GHCR mirror step can fail delivery"
# Never piped into `grep -q`: its early exit would kill the writer, and pipefail
# would then pass the violation it just found.
# The OS-package scan reports, signs clean passes with dev.codewire.os-scan=pass,
# uploads findings JSON/SBOM artifacts after shredding the pull login in
# always(), and then enforces the blocking vulnerability gate so a failed scan
# or missing attestation fails the job immediately instead of leaving an image
# unsigned for publish-release-manifest (codewire#5402, #8904).
scan_steps="$(awk '
  /^      - name: / { capture = ($0 ~ /image scan|OS packages/) }
  capture { print }
' <<<"$scan_job")"
scan_best_effort="$(grep -cE '^      - name: (Prepare the image scan|Scan the |Sign passing runtime image scan|Upload the runtime image scan)' <<<"$scan_steps")"
[[ "$scan_best_effort" -eq 4 && "$scan_best_effort" -eq "$(grep -c '^        continue-on-error: true$' <<<"$scan_steps")" ]] ||
  fail "an image scan, pass-signing, or upload step does not continue so cleanup and artifact upload still run"
grep -Fxq '    needs: [deploy-selection, dev-delivery-turn, build-service-images, build-daemon-image]' <<<"$scan_job" ||
  fail "scan-runtime-images-os does not run in parallel with publish-runtime-images right after build-service-images and build-daemon-image"
grep -Fq 'verify-fp-reuse.py check-os-scan' <<<"$scan_job" ||
  fail "scan-runtime-images-os does not check for existing verified os-scan=pass signatures"
grep -Fq 'verify-fp-reuse.py check-ghcr-mirror' <<<"$mirror_job" ||
  fail "mirror-runtime-images-ghcr does not check for existing mirrored and signed GHCR digests"
[[ "$(grep -n "^      - name: Remove the image scan's Harbor pull login$" <<<"$scan_job" | cut -d: -f1)" -lt \
   "$(grep -n '^      - name: Upload the runtime image scan findings$' <<<"$scan_job" | cut -d: -f1)" ]] ||
  fail "the runtime image scan findings upload runs before removing the Harbor pull login"
grep -Fq 'sign-runtime-image-set.sh --os-scan-pass' <<<"$scan_job" ||
  fail "scan-runtime-images-os does not sign passing OS-package scan attestations"
grep -Fq 'runtime-os-scan-findings-' <<<"$scan_job" ||
  fail "scan-runtime-images-os does not upload OS-package scan findings artifacts"
# shellcheck disable=SC2016
grep -Fq 'SQLITE_TMPDIR="$prewarm_tmp"' <<<"$scan_job" ||
  fail "scan-runtime-images-os does not run Grype DB pre-warm with disk-backed SQLITE_TMPDIR"
grep -Fq 'GRYPE_DB_VALIDATE_BY_HASH_ON_START=true' <<<"$scan_job" &&
  grep -Fq 'GRYPE_DB_VALIDATE_AGE=true' <<<"$scan_job" &&
  grep -Fq 'GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h' <<<"$scan_job" &&
  grep -Fq 'grype db status' <<<"$scan_job" ||
  fail "scan-runtime-images-os does not validate hash and 120h age on the pre-warmed Grype DB"
# shellcheck disable=SC2016
grep -Fq 'ln -s "$prewarm_db" "$supplychain_cache_root/grype/db"' <<<"$scan_job" ||
  fail "scan-runtime-images-os does not redirect /opt/supplychain/cache/grype/db to the single pre-warmed disk-backed DB before fanning out"
grep -Fq 'name: Enforce the runtime images OS-package vulnerability gate' <<<"$scan_job" ||
  fail "scan-runtime-images-os is missing its blocking OS-package vulnerability gate step"
runtime_gate_block="$(awk '/^      - name: / { capture = ($0 ~ /Enforce the runtime images OS-package vulnerability gate/) } capture { print }' <<<"$scan_job")"
if grep -Fq 'continue-on-error: true' <<<"$runtime_gate_block"; then
  fail "scan-runtime-images-os blocking OS-package vulnerability gate still continues on error"
fi
grep -Fq 'SIGN_SCANS_OUTCOME: ${{ steps.sign-scans.outcome }}' <<<"$runtime_gate_block" ||
  fail "scan-runtime-images-os blocking gate does not require --os-scan-pass signing"
[[ "$(grep -n '^      - name: Upload the runtime image scan findings$' <<<"$scan_job" | cut -d: -f1)" -lt \
   "$(grep -n '^      - name: Enforce the runtime images OS-package vulnerability gate$' <<<"$scan_job" | cut -d: -f1)" ]] ||
  fail "scan-runtime-images-os blocking gate runs before uploading scan findings"
[[ "$(grep -n '^      - name: Require this commit to move Dev forward before signing$' <<<"$manifest_publish_job" | cut -d: -f1)" -lt \
   "$(grep -n '^      - name: Publish the runtime image fingerprint tags$' <<<"$manifest_publish_job" | cut -d: -f1)" ]] ||
  fail "publish-release-manifest publishes runtime fp- tags before verifying Dev descent"
if grep -q 'continue-on-error' <<<"$publish_job"; then
  fail "a delivery step in publish-runtime-images continues on error"
fi
# shellcheck disable=SC2016
grep -Fq '"${RUNNER_TEMP:?}/codewire-dev-image-bundle.json"' <<<"$publish_job" ||
  fail "runtime signer does not consume the exact validated image bundle"
grep -Fq 'scripts/ci/trust/codewire-runtime-signing.pub' <<<"$publish_job" ||
  fail "runtime signer does not use the tracked public trust root"
bash -n "$RUNTIME_SIGNER"
[[ -x "$RUNTIME_SIGNER" ]] || fail "runtime signer is not executable"
openssl pkey -pubin -in "$RUNTIME_PUBLIC_KEY" -pubcheck -noout >/dev/null 2>&1 ||
  fail "tracked runtime signing public key is invalid"
[[ "$(openssl pkey -pubin -in "$RUNTIME_PUBLIC_KEY" -outform DER | sha256sum | cut -d' ' -f1)" == \
  64d7ac8c85493f8b600047ab27c48cb2bed516c94c25d5a532dafc3bf611bcff ]] ||
  fail "tracked runtime signing public key changed unexpectedly"
if grep -Fq 'promote-image-bundle.sh' <<<"$publish_job"; then
  fail "source workflow retains the retired deploy-writing promotion wrapper"
fi
for family in dashboard derp daemon services mesh; do
  grep -Fq -- "--candidate $family \"\$GITHUB_SHA\"" <<<"$publish_job" ||
    fail "runtime bundle omits $family"
done
for retired_dev_control in \
  '^  aggregate-image-promotion:' \
  '^  deploy-dev:' \
  'CODEWIRE_DEPLOY_PROMOTION_ENABLED' \
  'CODEWIRE_DEPLOY_OBSERVER_ENABLED' \
  'codewire-dev-promotion-receipt' \
  'gitea-upload-artifact' \
  'gitea-download-artifact' \
  'scripts/ci/deploy-dev.sh' \
  'scripts/ci/promote-image-bundle.sh'; do
  if grep -Eq "$retired_dev_control" "$WORKFLOW"; then
    fail "retired dev writer or observer remains in the source workflow: $retired_dev_control"
  fi
done

if grep -Fq '  dispatch-deploy-dev:' "$WORKFLOW"; then
  fail "deploy dispatch retains a second credential-bearing runner job"
fi
if grep -Fq 'CODEWIRE_DEPLOY_PROMOTION_TOKEN' "$WORKFLOW"; then
  fail "Dev delivery retains the retired static deploy credential"
fi
for dev_dispatch_source in \
  "$ROOT/scripts/ci/deploy/dispatch-deploy-dev.sh" \
  "$ROOT/scripts/ci/deploy/resolve-deployed-source.sh" \
  "$ROOT/scripts/ci/setup/fetch-forgejo-deploy-dev-token.sh"; do
  if grep -Fq 'CODEWIRE_DEPLOY_PROMOTION_TOKEN' "$dev_dispatch_source"; then
    fail "Dev dispatch source retains the retired static deploy credential"
  fi
done
# shellcheck disable=SC2016
grep -Fq 'scripts/ci/deploy/dispatch-deploy-dev.sh "${GITHUB_SHA:?}"' <<<"$manifest_publish_job" ||
  fail "deploy dispatch sends anything other than the workflow source SHA"
if grep -Fq 'dispatch-deploy-dev.sh' <<<"$publish_job"; then
  fail "publish-runtime-images must not dispatch promote-dev before release-manifest is published"
fi
grep -Fq 'return_run_info:true' "$ROOT/scripts/ci/deploy/dispatch-deploy-dev.sh" ||
  fail "Dev dispatch does not request its exact Forgejo run ID"
if grep -Fq 'wait-for-deploy-run.sh' "$ROOT/scripts/ci/deploy/dispatch-deploy-dev.sh"; then
  fail "Dev dispatch holds a source runner while the downstream run needs capacity"
fi
[[ ! -e "$ROOT/scripts/ci/deploy/wait-for-deploy-run.sh" ]] ||
  fail "retired source-runner deploy poller remains"
if grep -Eq 'candidate_ref|image_digest|deploy_commit|promotion-receipt' \
  "$ROOT/scripts/ci/deploy/dispatch-deploy-dev.sh"; then
  fail "source-to-deploy dispatch carries deployment state beyond the source SHA"
fi
# The hosted Dev overlay, its image pins and the Mesh HelmRelease live in
# codewire/deploy hosted/; its hosted guards check them. The source Mesh values
# below remain a render input.

assert_mesh_database_input() {
  local label="$1"
  local block="$2"
  grep -Eq '^[[:space:]]+enabled: true$' <<<"$block" ||
    fail "$label does not enable the dedicated Mesh database"
  grep -Eq '^[[:space:]]+secretName: ("?codewire-mesh-db-app"?)$' <<<"$block" ||
    fail "$label does not reference the CNPG Mesh app Secret"
  grep -Eq '^[[:space:]]+uriKey: ("?uri"?)$' <<<"$block" ||
    fail "$label does not select the CNPG URI key"
}

mesh_values_database="$(sed -n '/^database:$/,/^mesh:$/p' "$DEV_MESH_VALUES")"
assert_mesh_database_input "dev Mesh values" "$mesh_values_database"

assert_mesh_authorization_input() {
  local label="$1"
  local block="$2"
  grep -Eq '^[[:space:]]+url: "?https://codewire-orchestration\.dev\.svc\.cluster\.local:8088"?$' <<<"$block" ||
    fail "$label does not target the internal primary authorization TLS listener"
  grep -Eq '^[[:space:]]+tlsRootsConfigMap: "?codewire-orchestration-internal-roots"?$' <<<"$block" ||
    fail "$label does not verify the internal listener with its public roots"
  grep -Eq '^[[:space:]]+name: "?codewire-secrets"?$' <<<"$block" ||
    fail "$label does not use the existing HMAC Secret"
  grep -Eq '^[[:space:]]+key: "?SESSION_SECRET"?$' <<<"$block" ||
    fail "$label does not select the scoped HMAC key"
}

mesh_values_authorization="$(sed -n '/^meshAuthorization:$/,/^mesh:$/p' "$DEV_MESH_VALUES")"
assert_mesh_authorization_input "dev Mesh values" "$mesh_values_authorization"

assert_mesh_transport_input() {
  local label="$1" block="$2"
  grep -Eq '^[[:space:]]+baseURL: "?https://mesh\.codewire-dev\.sh"?$' <<<"$block" ||
    fail "$label does not select the Dev Mesh API"
  grep -Eq '^[[:space:]]+derpURL: "?https://derp\.codewire-dev\.sh"?$' <<<"$block" ||
    fail "$label must advertise the separate Dev DERP relay, not the Mesh API"
}

assert_mesh_transport_input "dev Mesh values" \
  "$(sed -n '/^mesh:$/,/^ingress:$/p' "$DEV_MESH_VALUES")"

# Render the actual chart: source values alone do not prove the process receives
# them. Helm is already a sealed prerequisite of the selected deploy verifier.
dev_mesh_transport="$(helm template codewire-mesh-dev "$MESH_CHART" \
  -f "$DEV_MESH_VALUES" --show-only templates/deployment.yaml)"
[[ "$(grep -Fc -- '--derp-url=' <<<"$dev_mesh_transport")" == 1 &&
   "$(grep -Fc -- '- "--derp-url=https://derp.codewire-dev.sh"' <<<"$dev_mesh_transport")" == 1 ]] ||
  fail "Dev Mesh does not receive exactly one separate DERP relay argument"
default_mesh_transport="$(helm template test "$MESH_CHART" \
  --set mesh.baseURL=https://mesh.example.test --show-only templates/deployment.yaml)"
if grep -Fq -- '--derp-url' <<<"$default_mesh_transport"; then
  fail "an unselected chart relay must not render an empty DERP override"
fi

# cw-egress is built and signed by Dev delivery but never delivered
# (private-docs designs/hosted-egress.md, "The image and its deployment").
[[ -n "$egress_build_job" && -n "$egress_sign_job" ]] || fail 'the cw-egress build or sign job is missing'
# Because publish-release-manifest waits for sign-egress-image and this job
# consumes nothing from publish-runtime-images, it starts in parallel right
# after dev-delivery-turn (or immediately when deploy_dev is false).
grep -Fxq '    needs: [deploy-selection, dev-delivery-turn]' <<<"$egress_build_job" ||
  fail 'the cw-egress build does not start right after deploy-selection and dev-delivery-turn'
if grep -E '^    needs:.*publish-runtime-images' <<<"$egress_build_job"; then
  fail 'the cw-egress build must not serialize behind publish-runtime-images'
fi
grep -Fq '    if: ${{ always() && ' <<<"$egress_build_job" ||
  fail 'the cw-egress build does not guard its start condition with always()'
grep -Fq "scripts/ci/images/check-fp-reuse.sh egress" <<<"$egress_build_job" ||
  fail 'the cw-egress build does not look for a verified signed image of its inputs first'
if grep -Eq 'sign-runtime-image-set|cosign|egress-image-tag.sh tag|dispatch-deploy-dev' <<<"$egress_build_job"; then
  fail 'the cw-egress build signs, tags or dispatches'
fi
# Nothing on the delivery path waits for either egress job (only sign-egress-image
# and dev-delivery-hand-on, which holds the BuildKit turn until builds settle).
if grep -E '^    needs:' "$WORKFLOW" | grep -Eq 'build-egress-image|sign-egress-image' \
    && [[ "$(grep -cE '^    needs:.*build-egress-image' "$WORKFLOW")" -ne 2 ]]; then
  fail 'a job other than the cw-egress sign or hand-on job waits for the cw-egress build'
fi
if [[ "$(grep -cE '^    needs:.*sign-egress-image' "$WORKFLOW")" -ne 1 ]]; then
  fail 'a job other than the additive manifest job waits for the cw-egress sign job'
fi
# The sign job signs only the build's reported digest, after main CI's
# verdict, and only while this commit's source tag still names it.
grep -Fq 'main-ci-verdict.py check' <<<"$egress_sign_job" ||
  fail 'the cw-egress sign job does not read main CI'"'"'s verdict'
grep -Fq "if: \${{ steps.verdict.outputs.verified == 'true' }}" <<<"$egress_sign_job" ||
  fail 'the cw-egress sign job signs without a verified verdict'
grep -Fq 'CODEWIRE_EGRESS_CANDIDATE: ${{ needs.build-egress-image.outputs.candidate_ref }}' <<<"$egress_sign_job" ||
  fail 'the cw-egress sign job signs something other than the build'"'"'s digest'
source_check_line="$(grep -n 'egress-image-tag.sh source-digest' <<<"$egress_sign_job" | cut -d: -f1)"
sign_line="$(grep -n 'sign-runtime-image-set.sh --egress' <<<"$egress_sign_job" | cut -d: -f1)"
tag_line="$(grep -n 'egress-image-tag.sh tag' <<<"$egress_sign_job" | cut -d: -f1)"
[[ -n "$source_check_line" && -n "$sign_line" && -n "$tag_line" ]] &&
  ((source_check_line < sign_line && sign_line < tag_line)) ||
  fail 'the cw-egress sign job does not check the source tag, then sign, then tag, in that order'
# The standard pod-runtime image (#5602) is built and signed on the run that
# holds the delivery turn, and never delivered: because it consumes nothing
# from publish-runtime-images, its build starts right after dev-delivery-turn
# in parallel with the delivery image builds, takes the kernels only from the
# parts cache, and nothing on the delivery path waits for it.
[[ -n "$pod_build_job" && -n "$pod_sign_job" ]] || fail 'the pod-runtime build or sign job is missing'
# A protected build refuses any untracked file in its source tree, so the
# image's context is assembled under the ignored .local-runtime/.
grep -qF -- '--output "$GITHUB_WORKSPACE/.local-runtime/pod-runtime-context"' <<<"$pod_build_job" &&
  grep -qF 'CODEWIRE_POD_RUNTIME_CONTEXT: ${{ github.workspace }}/.local-runtime/pod-runtime-context' <<<"$pod_build_job" ||
  fail 'the pod-runtime context is not assembled under the ignored .local-runtime/'
git -C "$ROOT" check-ignore -q .local-runtime/pod-runtime-context/Dockerfile ||
  fail 'the pod-runtime context path is not ignored, so a protected build would refuse it'
grep -Fxq '    needs: [deploy-selection, dev-delivery-turn]' <<<"$pod_build_job" ||
  fail 'the pod-runtime build does not start right after deploy-selection and dev-delivery-turn'
if grep -E '^    needs:.*publish-runtime-images' <<<"$pod_build_job"; then
  fail 'the pod-runtime build must not serialize behind publish-runtime-images'
fi
grep -Fq '    if: ${{ always() && ' <<<"$pod_build_job" ||
  fail 'the pod-runtime build does not guard its start condition with always()'
grep -Fq "needs.dev-delivery-turn.outputs.turn == 'go'" <<<"$pod_build_job" ||
  fail 'the pod-runtime build runs on a commit that does not hold the delivery turn'
grep -Fq 'LOCAL_RUNTIME_LINUX_X86_64_ONLY=1 LOCAL_RUNTIME_CPUS=16 LOCAL_RUNTIME_JOBS=12 CARGO_BUILD_JOBS=4' <<<"$pod_build_job" ||
  fail 'the pod-runtime build does not build only the Linux x86_64 target, bounded in its builder containers and Rust build jobs'
# One build at a time: its first step after the checkout skips the job while
# another run's pod-runtime build is running, and every later step waits on it.
first_steps="$(grep -E '^      - (uses|name):' <<<"$pod_build_job" | head -2)"
[[ "$first_steps" == *'actions-checkout'*$'\n'*'- name: Skip while another pod-runtime build runs' ]] ||
  fail "the in-flight skip is not the build job's first step after the checkout: $first_steps"
grep -Fq 'run: python3 -I -B scripts/ci/deploy/pod-runtime-build-in-flight.py' <<<"$pod_build_job" ||
  fail 'the in-flight step does not run the in-flight check'
grep -Fq "if: \${{ steps.in-flight.outputs.in_flight == 'false' }}" <<<"$pod_build_job" ||
  fail 'the pod-runtime build does not wait on the in-flight check'
grep -Fq "scripts/ci/images/check-fp-reuse.sh pod-runtime" <<<"$pod_build_job" ||
  fail 'the pod-runtime build does not look for a verified signed image of its inputs first'
grep -Fq 'LOCAL_RUNTIME_NO_BUILD=1' <<<"$pod_build_job" ||
  fail 'the pod-runtime build may build a slow part instead of skipping on a cache miss'
grep -Fq 'LOCAL_RUNTIME_MISSING_PARTS_FILE="$missing_file"' <<<"$pod_build_job" ||
  fail 'the pod-runtime build does not capture missing runtime parts and recipes'
if grep -Fq 'a runtime kernel is not in the parts cache' <<<"$pod_build_job"; then
  fail 'the pod-runtime build still prints the misleading kernel-only cache-miss warning'
fi
grep -Fq 'missing cached runtime part(s) in cw/v1/runtime-parts/: $missing_parts; cli-release.yaml populates runtime-parts' <<<"$pod_build_job" &&
  grep -Fq 'GITHUB_STEP_SUMMARY' <<<"$pod_build_job" ||
  fail 'the pod-runtime build does not report missing runtime part names, recipes and cli-release.yaml in warning and summary'
grep -Fq 'select-protected-rust-cache.sh' <<<"$pod_build_job" &&
  grep -Fq 'shred -u -- "$RUNNER_TEMP/codewire-sccache-r2-protected.aws"' <<<"$pod_build_job" ||
  fail 'the pod-runtime build does not select and remove the protected R2 compiler cache credential'
if grep -Eq 'sign-runtime-image-set|cosign|image-tag.sh tag|dispatch-deploy-dev' <<<"$pod_build_job"; then
  fail 'the pod-runtime build signs, tags or dispatches'
fi
if [[ "$(grep -cE '^    needs:.*sign-pod-runtime-image' "$WORKFLOW")" -ne 2 ]] \
    || [[ "$(grep -cE '^    needs:.*build-pod-runtime-image' "$WORKFLOW")" -ne 2 ]]; then
  fail 'a job other than prepare-workspace-disk-inputs, pod-runtime sign, hand-on, or release-manifest waits for the pod-runtime jobs'
fi
grep -Fq "if: \${{ steps.verdict.outputs.verified == 'true' }}" <<<"$pod_sign_job" ||
  fail 'the pod-runtime sign job signs without a verified verdict'
grep -Fq 'CODEWIRE_POD_RUNTIME_CANDIDATE: ${{ needs.build-pod-runtime-image.outputs.candidate_ref }}' <<<"$pod_sign_job" ||
  fail 'the pod-runtime sign job signs something other than the build'"'"'s digest'
source_check_line="$(grep -n 'pod-runtime-image-tag.sh source-digest' <<<"$pod_sign_job" | cut -d: -f1)"
sign_line="$(grep -n 'sign-runtime-image-set.sh --pod-runtime' <<<"$pod_sign_job" | cut -d: -f1)"
tag_line="$(grep -n 'pod-runtime-image-tag.sh tag' <<<"$pod_sign_job" | cut -d: -f1)"
[[ -n "$source_check_line" && -n "$sign_line" && -n "$tag_line" ]] &&
  ((source_check_line < sign_line && sign_line < tag_line)) ||
  fail 'the pod-runtime sign job does not check the source tag, then sign, then tag, in that order'
if grep -Fq 'rerun-pod-runtime-pin-propose.py' <<<"$pod_sign_job"; then
  fail 'the pod-runtime sign job still triggers retired per-commit bot pin proposals (#8904)'
fi
# The /dev/kvm device plugin's image (#6202) is built and signed the same way:
# only on the run that holds the delivery turn, never delivered, and signed
# only after main CI's verdict, as the build reported it. Because it consumes
# nothing from publish-runtime-images and publish-release-manifest waits for
# its sign job, it starts in parallel right after dev-delivery-turn.
[[ -n "$plugin_build_job" && -n "$plugin_sign_job" ]] || fail 'the device plugin build or sign job is missing'
grep -Fxq '    needs: [deploy-selection, dev-delivery-turn]' <<<"$plugin_build_job" ||
  fail 'the device plugin build does not start right after deploy-selection and dev-delivery-turn'
if grep -E '^    needs:.*publish-runtime-images' <<<"$plugin_build_job"; then
  fail 'the device plugin build must not serialize behind publish-runtime-images'
fi
grep -Fq "needs.dev-delivery-turn.outputs.turn == 'go'" <<<"$plugin_build_job" ||
  fail 'the device plugin build runs on a commit that does not hold the delivery turn'
grep -Fq "scripts/ci/images/check-fp-reuse.sh kvm-device-plugin" <<<"$plugin_build_job" ||
  fail 'the device plugin build does not look for a verified signed image of its inputs first'
grep -Fq 'run: scripts/ci/images/build-push-runtime-images.sh kvm-device-plugin' <<<"$plugin_build_job" ||
  fail 'the device plugin build does not build its own family'
if grep -Eq 'sign-runtime-image-set|cosign|image-tag.sh tag|dispatch-deploy-dev' <<<"$plugin_build_job"; then
  fail 'the device plugin build signs, tags or dispatches'
fi
if [[ "$(grep -cE '^    needs:.*build-kvm-device-plugin-image' "$WORKFLOW")" -ne 2 ]]; then
  fail 'a job other than the device plugin sign or hand-on job waits for the device plugin build'
fi
grep -Fq 'main-ci-verdict.py check' <<<"$plugin_sign_job" ||
  fail 'the device plugin sign job does not read main CI'"'"'s verdict'
grep -Fq "if: \${{ steps.verdict.outputs.verified == 'true' }}" <<<"$plugin_sign_job" ||
  fail 'the device plugin sign job signs without a verified verdict'
grep -Fq 'CODEWIRE_KVM_DEVICE_PLUGIN_CANDIDATE: ${{ needs.build-kvm-device-plugin-image.outputs.candidate_ref }}' <<<"$plugin_sign_job" ||
  fail 'the device plugin sign job signs something other than the build'"'"'s digest'
source_check_line="$(grep -n 'kvm-device-plugin-image-tag.sh source-digest' <<<"$plugin_sign_job" | cut -d: -f1)"
sign_line="$(grep -n 'sign-runtime-image-set.sh --kvm-device-plugin' <<<"$plugin_sign_job" | cut -d: -f1)"
tag_line="$(grep -n 'kvm-device-plugin-image-tag.sh tag' <<<"$plugin_sign_job" | cut -d: -f1)"
[[ -n "$source_check_line" && -n "$sign_line" && -n "$tag_line" ]] &&
  ((source_check_line < sign_line && sign_line < tag_line)) ||
  fail 'the device plugin sign job does not check the source tag, then sign, then tag, in that order'
# The parallel bare-metal Talos worker image (cw-metal-worker, #8109) is built
# and signed on the run that holds the delivery turn, and signed only after
# main CI's verdict, as the build reported it. Because it consumes nothing from
# publish-runtime-images and publish-release-manifest waits for its sign job,
# it starts in parallel right after dev-delivery-turn.
[[ -n "$metal_worker_build_job" && -n "$metal_worker_sign_job" ]] || fail 'the metal-worker build or sign job is missing'
grep -Fxq '    needs: [deploy-selection, dev-delivery-turn]' <<<"$metal_worker_build_job" ||
  fail 'the metal-worker build does not start right after deploy-selection and dev-delivery-turn'
if grep -E '^    needs:.*publish-runtime-images' <<<"$metal_worker_build_job"; then
  fail 'the metal-worker build must not serialize behind publish-runtime-images'
fi
grep -Fq "needs.dev-delivery-turn.outputs.turn == 'go'" <<<"$metal_worker_build_job" ||
  fail 'the metal-worker build runs on a commit that does not hold the delivery turn'
grep -Fq "scripts/ci/images/check-fp-reuse.sh metal-worker" <<<"$metal_worker_build_job" ||
  fail 'the metal-worker build does not look for a verified signed image of its inputs first'
grep -Fq 'run: scripts/ci/images/build-push-runtime-images.sh metal-worker' <<<"$metal_worker_build_job" ||
  fail 'the metal-worker build does not build its own family'
if grep -Eq 'sign-runtime-image-set|cosign|image-tag.sh tag|dispatch-deploy-dev' <<<"$metal_worker_build_job"; then
  fail 'the metal-worker build signs, tags or dispatches'
fi
if [[ "$(grep -cE '^    needs:.*build-metal-worker-image' "$WORKFLOW")" -ne 2 ]]; then
  fail 'a job other than the metal-worker sign or hand-on job waits for the metal-worker build'
fi
grep -Fq 'main-ci-verdict.py check' <<<"$metal_worker_sign_job" ||
  fail 'the metal-worker sign job does not read main CI'"'"'s verdict'
grep -Fq "if: \${{ steps.verdict.outputs.verified == 'true' }}" <<<"$metal_worker_sign_job" ||
  fail 'the metal-worker sign job signs without a verified verdict'
grep -Fq 'CODEWIRE_METAL_WORKER_CANDIDATE: ${{ needs.build-metal-worker-image.outputs.candidate_ref }}' <<<"$metal_worker_sign_job" ||
  fail 'the metal-worker sign job signs something other than the build'"'"'s digest'
source_check_line="$(grep -n 'metal-worker-image-tag.sh source-digest' <<<"$metal_worker_sign_job" | cut -d: -f1)"
sign_line="$(grep -n 'sign-runtime-image-set.sh --metal-worker' <<<"$metal_worker_sign_job" | cut -d: -f1)"
tag_line="$(grep -n 'metal-worker-image-tag.sh tag' <<<"$metal_worker_sign_job" | cut -d: -f1)"
[[ -n "$source_check_line" && -n "$sign_line" && -n "$tag_line" ]] &&
  ((source_check_line < sign_line && sign_line < tag_line)) ||
  fail 'the metal-worker sign job does not check the source tag, then sign, then tag, in that order'
if grep -Fq 'rerun-metal-worker-pin-propose.py' <<<"$metal_worker_sign_job"; then
  fail 'the metal-worker sign job still triggers retired per-commit bot pin proposals (#8904)'
fi
# The in-TEE SEV-SNP Trustee custody daemon image (codewire-trustee-custody, #76)
# is built and signed the same way, starting in parallel right after
# dev-delivery-turn instead of serializing behind publish-runtime-images.
[[ -n "$trustee_custody_build_job" && -n "$trustee_custody_sign_job" ]] || fail 'the trustee-custody build or sign job is missing'
grep -Fxq '    needs: [deploy-selection, dev-delivery-turn]' <<<"$trustee_custody_build_job" ||
  fail 'the trustee-custody build does not start right after deploy-selection and dev-delivery-turn'
if grep -E '^    needs:.*publish-runtime-images' <<<"$trustee_custody_build_job"; then
  fail 'the trustee-custody build must not serialize behind publish-runtime-images'
fi
grep -Fq "needs.dev-delivery-turn.outputs.turn == 'go'" <<<"$trustee_custody_build_job" ||
  fail 'the trustee-custody build runs on a commit that does not hold the delivery turn'
grep -Fq "scripts/ci/images/check-fp-reuse.sh trustee-custody" <<<"$trustee_custody_build_job" ||
  fail 'the trustee-custody build does not look for a verified signed image of its inputs first'
grep -Fq 'run: scripts/ci/images/build-push-runtime-images.sh trustee-custody' <<<"$trustee_custody_build_job" ||
  fail 'the trustee-custody build does not build its own family'
if grep -Eq 'sign-runtime-image-set|cosign|image-tag.sh tag|dispatch-deploy-dev' <<<"$trustee_custody_build_job"; then
  fail 'the trustee-custody build signs, tags or dispatches'
fi
if [[ "$(grep -cE '^    needs:.*build-trustee-custody-image' "$WORKFLOW")" -ne 2 ]]; then
  fail 'a job other than the trustee-custody sign or hand-on job waits for the trustee-custody build'
fi
grep -Fq 'main-ci-verdict.py check' <<<"$trustee_custody_sign_job" ||
  fail 'the trustee-custody sign job does not read main CI'"'"'s verdict'
grep -Fq "if: \${{ steps.verdict.outputs.verified == 'true' }}" <<<"$trustee_custody_sign_job" ||
  fail 'the trustee-custody sign job signs without a verified verdict'
grep -Fq 'CODEWIRE_TRUSTEE_CUSTODY_CANDIDATE: ${{ needs.build-trustee-custody-image.outputs.candidate_ref }}' <<<"$trustee_custody_sign_job" ||
  fail 'the trustee-custody sign job signs something other than the build'"'"'s digest'
source_check_line="$(grep -n 'trustee-custody-image-tag.sh source-digest' <<<"$trustee_custody_sign_job" | cut -d: -f1)"
sign_line="$(grep -n 'sign-runtime-image-set.sh --trustee-custody' <<<"$trustee_custody_sign_job" | cut -d: -f1)"
tag_line="$(grep -n 'trustee-custody-image-tag.sh tag' <<<"$trustee_custody_sign_job" | cut -d: -f1)"
[[ -n "$source_check_line" && -n "$sign_line" && -n "$tag_line" ]] &&
  ((source_check_line < sign_line && sign_line < tag_line)) ||
  fail 'the trustee-custody sign job does not check the source tag, then sign, then tag, in that order'
# Each single-image OS-package sign job (egress, kvm-device-plugin, pod-runtime)
# runs the OS-package scan after signing, shreds the pull-only Harbor login in
# always(), signs clean passes with --os-scan-pass, uploads findings JSON/SBOM
# artifacts, and then fails the job via a blocking verdict step if the scan
# failed (#5402). Dev delivery never depends on these jobs.
assert_single_image_os_scan() {
  local family="$1" job="$2"
  grep -Fq "run: scripts/ci/images/scan-runtime-image-os.sh $family \"\$IMAGE\"" <<<"$job" ||
    fail "the $family sign job does not scan the signed digest with scan-runtime-image-os.sh"
  grep -Fq 'run: scripts/ci/images/image-scan-login.sh prepare "$IMAGE"' <<<"$job" ||
    fail "the $family sign job does not prepare a private Harbor pull login for scanning"
  grep -Fq 'run: scripts/ci/images/image-scan-login.sh remove "$SCAN_DOCKER_CONFIG"' <<<"$job" ||
    fail "the $family sign job does not remove the scan Harbor pull login"
  grep -Fq "if: \${{ always() && steps.scan-auth.outputs.docker_config != '' }}" <<<"$job" ||
    fail "the $family sign job does not remove the scan login unconditionally"
  grep -Fq "sign-runtime-image-set.sh --os-scan-pass" <<<"$job" ||
    fail "the $family sign job does not sign passing OS-package scan attestations"
  grep -Fq "name: $family-os-scan-findings-" <<<"$job" ||
    fail "the $family sign job does not upload OS-package scan findings artifacts"
  grep -Fq "name: Enforce the $family OS-package vulnerability gate" <<<"$job" ||
    fail "the $family sign job is missing its blocking OS-package vulnerability gate step"
  local sign_pos scan_pos remove_pos sign_scan_pos upload_pos gate_pos tag_pos
  sign_pos="$(grep -n 'sign-runtime-image-set.sh --' <<<"$job" | head -n 1 | cut -d: -f1)"
  scan_pos="$(grep -n "scan-runtime-image-os.sh $family" <<<"$job" | cut -d: -f1)"
  remove_pos="$(grep -n 'image-scan-login.sh remove' <<<"$job" | cut -d: -f1)"
  sign_scan_pos="$(grep -n 'sign-runtime-image-set.sh --os-scan-pass' <<<"$job" | cut -d: -f1)"
  upload_pos="$(grep -n "name: $family-os-scan-findings-" <<<"$job" | cut -d: -f1)"
  gate_pos="$(grep -n "name: Enforce the $family OS-package vulnerability gate" <<<"$job" | cut -d: -f1)"
  tag_pos="$(grep -n "$family-image-tag.sh tag" <<<"$job" | cut -d: -f1)"
  [[ -n "$sign_pos" && -n "$scan_pos" && "$sign_pos" -lt "$scan_pos" ]] ||
    fail "the $family OS-package scan runs before signing"
  [[ -n "$remove_pos" && -n "$upload_pos" && "$remove_pos" -lt "$upload_pos" ]] ||
    fail "the $family findings upload runs before removing the Harbor pull login"
  [[ -n "$sign_scan_pos" && -n "$gate_pos" && "$sign_scan_pos" -lt "$gate_pos" ]] ||
    fail "the $family --os-scan-pass signing does not run before the blocking gate"
  [[ -n "$upload_pos" && -n "$gate_pos" && "$upload_pos" -lt "$gate_pos" ]] ||
    fail "the $family blocking gate runs before uploading scan findings"
  [[ -n "$gate_pos" && -n "$tag_pos" && "$gate_pos" -lt "$tag_pos" ]] ||
    fail "the $family fp- fingerprint tag is published before the blocking OS-package vulnerability gate (#7446)"
  local gate_block tag_block
  gate_block="$(awk -v fam="$family" '/^      - name: / { capture = ($0 ~ ("Enforce the " fam " OS-package vulnerability gate")) } capture { print }' <<<"$job")"
  if grep -Fq 'continue-on-error: true' <<<"$gate_block"; then
    fail "the $family blocking OS-package vulnerability gate still continues on error"
  fi
  grep -Fq 'SIGN_SCAN_OUTCOME: ${{ steps.sign-scan.outcome }}' <<<"$gate_block" ||
    fail "the $family blocking OS-package vulnerability gate does not require --os-scan-pass signing"
  tag_block="$(awk -v fam="$family" '/^      - name: / { capture = ($0 ~ ("Publish the (cw-)?" fam " fingerprint tag")) } capture { print }' <<<"$job")"
  grep -Fq "$family-image-tag.sh tag" <<<"$tag_block" ||
    fail "the $family fp- tag is not in its own post-gate publish step"
  if grep -Eq 'continue-on-error: true|always\(\)' <<<"$tag_block"; then
    fail "the $family fp- tag publish step must be fail-closed"
  fi
  grep -Fq "steps.scan.outcome == 'success'" <<<"$tag_block" &&
    grep -Fq "steps.sign-scan.outcome == 'success'" <<<"$tag_block" ||
    fail "the $family fp- tag publish step does not gate on passing OS scan and scan-pass signing"
}
assert_single_image_os_scan egress "$egress_sign_job"
assert_single_image_os_scan kvm-device-plugin "$plugin_sign_job"
assert_single_image_os_scan metal-worker "$metal_worker_sign_job"
assert_single_image_os_scan trustee-custody "$trustee_custody_sign_job"
assert_single_image_os_scan pod-runtime "$pod_sign_job"
if grep -Fq 'IMAGE_VULN_EXCEPTIONS_FILE' "$WORKFLOW"; then
  fail 'Deploy Dev overrides the tracked image vulnerability exceptions file'
fi
# Only the publish job and the six single-image sign jobs sign, in every workflow
# (8 delivery/mirror/single image signatures + 6 --os-scan-pass attestation steps).
signers="$(grep -l 'sign-runtime-image-set.sh' "$ROOT"/.gitea/workflows/*.yaml)"
[[ "$signers" == "$WORKFLOW" ]] || fail "a workflow other than Deploy Dev signs runtime images: $signers"
[[ "$(grep -c 'sign-runtime-image-set.sh' "$WORKFLOW")" -eq 14 ]] ||
  fail 'a job other than the publish job and the cw-egress, device plugin, metal-worker, trustee-custody, pod-runtime and workspace disk sign jobs signs runtime images'

# The standard workspace disk (#5602): its inputs are prepared on the trusted
# light runner, it is built on the KVM runner, which holds no credential, and
# it is pushed and signed back on the trusted light runner. It builds only on
# the run that holds the delivery turn, and nothing on the delivery path
# waits for it.
[[ -n "$disk_inputs_job" && -n "$disk_build_job" && -n "$disk_publish_job" && -n "$disk_sign_job" ]] ||
  fail 'a workspace disk job is missing'
grep -Fxq '    needs: [deploy-selection, dev-delivery-turn, sign-pod-runtime-image]' <<<"$disk_inputs_job" &&
  grep -Fq "needs.dev-delivery-turn.outputs.turn == 'go'" <<<"$disk_inputs_job" &&
  grep -Fq "needs.deploy-selection.outputs.workspace_disk_image_fingerprint != ''" <<<"$disk_inputs_job" ||
  fail 'the workspace disk inputs do not wait for the delivery turn, sign-pod-runtime-image and a fingerprint'
grep -Fq 'scripts/ci/images/check-fp-reuse.sh workspace-disk' <<<"$disk_inputs_job" ||
  fail 'the workspace disk inputs do not look for a verified signed disk of these inputs first'
grep -Fq 'reused_ref: ${{ steps.existing.outputs.reused_ref }}' <<<"$disk_inputs_job" &&
  grep -Fq 'CODEWIRE_FP_REUSE_REF_FILE=' <<<"$disk_inputs_job" ||
  fail 'the workspace disk inputs do not emit the verified reused_ref digest on fp-reuse hit'
if grep -Fq 'deployments/k8s/orchestration/pod-runtime-image.digest' <<<"$disk_inputs_job"; then
  fail 'prepare-workspace-disk-inputs still reads stale pod-runtime-image.digest from git (#8904)'
fi
grep -Fq 'pod-runtime-image-tag.sh fp-digest' <<<"$disk_inputs_job" &&
  grep -Fq 'needs.sign-pod-runtime-image.outputs.signed_ref' <<<"$disk_inputs_job" ||
  fail 'prepare-workspace-disk-inputs does not resolve pod-runtime from sign-pod-runtime-image or fp-digest'
verify_line="$(grep -n 'verify-runtime-image-signatures.sh --pod-runtime' <<<"$disk_inputs_job" | cut -d: -f1)"
pull_line="$(grep -n 'docker pull "$ref"' <<<"$disk_inputs_job" | cut -d: -f1)"
[[ -n "$verify_line" && -n "$pull_line" ]] && ((verify_line < pull_line)) ||
  fail 'the workspace disk inputs pull the pod-runtime image before checking its signature'
# shellcheck disable=SC2016 # Match the literal workflow expression.
grep -Fxq "    runs-on: \${{ vars.CODEWIRE_CI_RUNNER_TRUSTED_MEDIUM_KVM || 'unset-CODEWIRE_CI_RUNNER_TRUSTED_MEDIUM_KVM' }}" <<<"$disk_build_job" ||
  fail 'the workspace disk is not built on the KVM runner'
if grep -Eq 'enable-openid-connect|OPENBAO|secrets\.|fetch-openbao|docker login|sign-runtime-image-set|GITEA_TOKEN|github\.token' <<<"$disk_build_job"; then
  fail 'the KVM job requests or reads a credential'
fi
first_step="$(grep -m1 -E '^      - (name|uses):' <<<"$disk_build_job")"
[[ "$first_step" == "      - name: Clear this job's work directory" ]] &&
  grep -Fq 'rm -rf -- "${DISK_WORK:?}"' <<<"$disk_build_job" ||
  fail 'the KVM job does not clear its own work directory before anything else'
last_step="$(awk '/^      - name: /{name=$0} END{print name}' <<<"$disk_build_job")"
[[ "$last_step" == '      - name: Remove this job'"'"'s work directory' ]] &&
  grep -A1 -F "$last_step" <<<"$disk_build_job" | grep -Fq 'if: ${{ always() }}' ||
  fail 'the KVM job does not remove its work directory last, failure included'
grep -Fq -- '--sha256 "$INPUTS_SHA256"' <<<"$disk_build_job" &&
  grep -Fq 'INPUTS_SHA256: ${{ needs.prepare-workspace-disk-inputs.outputs.inputs_sha256 }}' <<<"$disk_build_job" &&
  grep -Fq 'scripts/ci/images/workspace-disk-source.py show public-image' <<<"$disk_build_job" ||
  fail 'the KVM job does not check its inputs against the sha256 the inputs job reported or resolve its source via workspace-disk-source.py'
grep -Fq 'DISK_SHA256: ${{ needs.build-workspace-disk.outputs.disk_sha256 }}' <<<"$disk_publish_job" &&
  grep -Fq 'workspace-disk-inputs.py unpack-disk' <<<"$disk_publish_job" &&
  grep -Fq -- '--sha256 "$DISK_SHA256"' <<<"$disk_publish_job" &&
  grep -Fq 'scripts/ci/images/workspace-disk-source.py show harbor-image' <<<"$disk_publish_job" &&
  grep -Fq 'run: scripts/ci/images/build-push-runtime-images.sh workspace-disk' <<<"$disk_publish_job" ||
  fail 'the workspace disk is pushed without checking the sha256 the KVM job reported or naming its source via workspace-disk-source.py'
grep -Fq 'select-protected-rust-cache.sh' <<<"$disk_inputs_job" &&
  grep -Fq 'shred -u -- "$RUNNER_TEMP/codewire-sccache-r2-protected.aws"' <<<"$disk_inputs_job" ||
  fail 'prepare-workspace-disk-inputs does not select and remove the protected R2 compiler cache credential'
git -C "$ROOT" check-ignore -q .local-runtime/workspace-disk-context/image.raw ||
  fail 'the workspace disk context path is not ignored, so a protected build would refuse it'
grep -Fq "if: \${{ steps.verdict.outputs.verified == 'true' }}" <<<"$disk_sign_job" &&
  grep -Fq 'CODEWIRE_WORKSPACE_DISK_CANDIDATE: ${{ needs.publish-workspace-disk.outputs.candidate_ref }}' <<<"$disk_sign_job" ||
  fail 'the workspace disk sign job signs without a verified verdict, or something other than the pushed digest'
source_check_line="$(grep -n 'workspace-disk-image-tag.sh source-digest' <<<"$disk_sign_job" | cut -d: -f1)"
sign_line="$(grep -n 'sign-runtime-image-set.sh --workspace-disk' <<<"$disk_sign_job" | cut -d: -f1)"
tag_line="$(grep -n 'workspace-disk-image-tag.sh tag' <<<"$disk_sign_job" | cut -d: -f1)"
[[ -n "$source_check_line" && -n "$sign_line" && -n "$tag_line" ]] &&
  ((source_check_line < sign_line && sign_line < tag_line)) ||
  fail 'the workspace disk sign job does not check the source tag, then sign, then tag, in that order'
for job in prepare-workspace-disk-inputs build-workspace-disk publish-workspace-disk sign-workspace-disk; do
  waiting="$(grep -cE "^    needs:.*\b$job\b" "$WORKFLOW" || true)"
  expected=1
  if [[ "$job" == "prepare-workspace-disk-inputs" ]]; then
    expected=2
  fi
  [[ "$waiting" -eq "$expected" ]] || fail "a job outside the workspace disk chain or additive manifest job waits for $job"
done

# Release-manifest publication and Dev promotion dispatch (#8904): trusted
# runner only, gated on main CI verdict, OS scan, and Dev descent (--allow-current
# for signing, strict descent for dispatching), and dispatches promote-dev only
# after publish-release-manifest.py publish succeeds.
[[ -n "$manifest_publish_job" ]] || fail 'publish-release-manifest job is missing'
if grep -Fq 'continue-on-error: true' <<<"$manifest_publish_job"; then
  fail 'publish-release-manifest must fail closed now that it gates promote-dev dispatch'
fi
grep -Fq 'scan-runtime-images-os' <<<"$manifest_publish_job" ||
  fail 'publish-release-manifest must wait for scan-runtime-images-os'
grep -Fq 'main-ci-verdict.py check' <<<"$manifest_publish_job" ||
  fail 'publish-release-manifest does not read main CI verdict'
grep -Fq 'scripts/ci/deploy/require-dev-descent.sh --allow-current signing' <<<"$manifest_publish_job" ||
  fail 'publish-release-manifest does not allow current Dev source when signing'
grep -Fq 'scripts/ci/images/publish-release-manifest.py publish' <<<"$manifest_publish_job" ||
  fail 'publish-release-manifest does not publish through publish-release-manifest.py'
grep -Fxq "        if: \${{ steps.publish-manifest.outcome == 'success' }}" \
  <<<"$(step_of_job "$manifest_publish_job" 'Require this commit to move Dev forward before dispatch')" ||
  fail 'publish-release-manifest does not gate dispatch descent check on manifest publication'
grep -Fxq "        if: \${{ steps.descent-before-dispatch.outputs.deliver == 'true' }}" \
  <<<"$(step_of_job "$manifest_publish_job" 'Dispatch only the canonical source SHA')" ||
  fail 'publish-release-manifest does not gate promote-dev dispatch on descent check'

# Each auxiliary sign job emits its exact signed_ref output so
# publish-release-manifest verifies built-in-run digests directly rather than
# re-resolving the mutable Harbor :fp-* tag (#8904).
for pair in \
  "sign-egress-image:egress_sign_job:CODEWIRE_EGRESS_CANDIDATE" \
  "sign-kvm-device-plugin-image:plugin_sign_job:CODEWIRE_KVM_DEVICE_PLUGIN_CANDIDATE" \
  "sign-metal-worker-image:metal_worker_sign_job:CODEWIRE_METAL_WORKER_CANDIDATE" \
  "sign-trustee-custody-image:trustee_custody_sign_job:CODEWIRE_TRUSTEE_CUSTODY_CANDIDATE" \
  "sign-pod-runtime-image:pod_sign_job:CODEWIRE_POD_RUNTIME_CANDIDATE" \
  "sign-workspace-disk:disk_sign_job:CODEWIRE_WORKSPACE_DISK_CANDIDATE"; do
  IFS=: read -r job_name var_name cand_env <<<"$pair"
  job_text="${!var_name}"
  grep -Fq 'signed_ref: ${{ steps.' <<<"$job_text" ||
    fail "$job_name does not expose signed_ref job output"
  grep -Fq "echo \"signed_ref=\$${cand_env}\" >>\"\$GITHUB_OUTPUT\"" <<<"$job_text" ||
    fail "$job_name does not write signed_ref to GITHUB_OUTPUT"
done
for env_expr in \
  'POD_RUNTIME_SIGNED_REF: ${{ needs.sign-pod-runtime-image.outputs.signed_ref }}' \
  'METAL_WORKER_SIGNED_REF: ${{ needs.sign-metal-worker-image.outputs.signed_ref }}' \
  'EGRESS_SIGNED_REF: ${{ needs.sign-egress-image.outputs.signed_ref }}' \
  'KVM_DEVICE_PLUGIN_SIGNED_REF: ${{ needs.sign-kvm-device-plugin-image.outputs.signed_ref }}' \
  'WORKSPACE_DISK_SIGNED_REF: ${{ needs.sign-workspace-disk.outputs.signed_ref }}' \
  'WORKSPACE_DISK_REUSED_REF: ${{ needs.prepare-workspace-disk-inputs.outputs.reused_ref }}'; do
  grep -Fq "$env_expr" <<<"$manifest_publish_job" ||
    fail "publish-release-manifest is missing $env_expr"
done

# publish-release-manifest runs on CODEWIRE_CI_RUNNER_TRUSTED_LIGHT and must
# extract workspace-disk dm-verity metadata from its verified OCI manifest/config
# and derive image_disk_id from the paired workspace manifest rather than
# invoking `docker create` on the FROM-scratch multi-GiB disk image or
# conflating verityRootHash (image_disk_id) with dmVerityRootHash.
grep -Fq '"disk-metadata"' <<<"$manifest_publish_job" ||
  fail 'publish-release-manifest does not extract workspace-disk metadata via disk-metadata'
grep -Fq '"--workspace-digest", ws_res["digest"]' <<<"$manifest_publish_job" ||
  fail 'publish-release-manifest does not pass --workspace-digest to disk-metadata'
grep -Fq '"verityRootHash": record["image_disk_id"]' <<<"$manifest_publish_job" ||
  fail 'publish-release-manifest must populate diskMetadata.verityRootHash from record["image_disk_id"]'
grep -Fq '"dmVerityRootHash": record["verity_root_hash"]' <<<"$manifest_publish_job" ||
  fail 'publish-release-manifest must populate diskMetadata.dmVerityRootHash from record["verity_root_hash"]'
grep -Fq 'ThreadPoolExecutor' <<<"$manifest_publish_job" ||
  fail 'publish-release-manifest does not parallelize component verify-fp-reuse checks'
if grep -Fq '"docker", "create", disk_res' <<<"$manifest_publish_job"; then
  fail 'publish-release-manifest must not run docker create on workspace-disk'
fi

printf '[test-deploy-dev] SHA-only dispatch contract passed\n'
