#!/usr/bin/env bash
# Scan one published image's OS packages by exact digest (#5402).
#
#   scan-runtime-image-os.sh NAME REGISTRY/REPOSITORY@sha256:<64 hex>
#
# Runs the job image's sealed supplychain at EXPECTED_SUPPLYCHAIN to generate
# and validate the SPDX SBOM (RUNNER_TEMP/os-scan-NAME.spdx.json), enforce a
# fresh Grype vulnerability database (update check required, <= 120h), and fail
# on any fixable High or Critical OS-package finding unless an unexpired entry
# in .supplychain/image-vulnerability-exceptions.json covers it. Unfixed
# findings are written to RUNNER_TEMP/os-scan-NAME-findings.json and appended
# to GITHUB_STEP_SUMMARY and never fail the scan. On a clean pass, a verified
# pass receipt (RUNNER_TEMP/os-scan-NAME-pass.json) is emitted for Cosign
# attestation signing. Registry access is the caller's DOCKER_CONFIG
# (image-scan-login.sh).
set -euo pipefail

# The job image's supplychain is a selector over sealed versions: unset, it
# runs the default; set, exactly that revision or nothing (the supply-chain
# scan pins it the same way).
readonly EXPECTED_SUPPLYCHAIN=47a53e3035dbbd040f3249bd2ac858617a7c8fd7
export EXPECTED_SUPPLYCHAIN

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly POLICY_HELPER="$ROOT/scripts/ci/images/image-os-scan-policy.py"
readonly TOOLS_INSTALLER="${IMAGE_SCAN_TOOLS_INSTALLER:-$ROOT/scripts/ci/images/install-image-scan-tools.sh}"
readonly EXCEPTIONS_FILE="${IMAGE_VULN_EXCEPTIONS_FILE:-$ROOT/.supplychain/image-vulnerability-exceptions.json}"

fail() {
  printf '[scan-runtime-image-os] ERROR: %s\n' "$*" >&2
  exit 1
}

[[ $# -eq 2 ]] || {
  echo 'usage: scan-runtime-image-os.sh NAME REGISTRY/REPOSITORY@sha256:<64 hex>' >&2
  exit 2
}
name="$1" image="$2"
[[ "$name" =~ ^[a-z][a-z0-9-]{0,31}$ ]] || fail "the image name is not a short lowercase name"
[[ "$image" =~ ^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$ ]] ||
  fail "the image is not one exact registry digest reference"
[[ "$(supplychain version)" == "supplychain $EXPECTED_SUPPLYCHAIN" ]] ||
  fail "the job image's supplychain is not $EXPECTED_SUPPLYCHAIN"
[[ -f "$EXCEPTIONS_FILE" && ! -L "$EXCEPTIONS_FILE" ]] ||
  fail "the image vulnerability exceptions file is missing or a symlink: $EXCEPTIONS_FILE"

today_args=()
if [[ -n "${IMAGE_SCAN_TODAY:-}" ]]; then
  today_args=(--today "$IMAGE_SCAN_TODAY")
fi
python3 -I -B "$POLICY_HELPER" validate --exceptions "$EXCEPTIONS_FILE" "${today_args[@]}" >/dev/null ||
  fail "the image vulnerability exceptions file failed validation"

runner_temp="${RUNNER_TEMP:?}"
sbom_path="$runner_temp/os-scan-$name.spdx.json"
findings_path="$runner_temp/os-scan-$name-findings.json"
pass_receipt_path="$runner_temp/os-scan-$name-pass.json"
rm -f -- "$findings_path" "$pass_receipt_path"

# Ensure SHA-256-pinned syft and grype are available on PATH when the CI runner
# image does not seal them yet (reusing $runner_temp/os-scan-tools across scans
# in the same job).
if ! command -v syft >/dev/null 2>&1 || ! command -v grype >/dev/null 2>&1; then
  tools_dir="$runner_temp/os-scan-tools"
  "$TOOLS_INSTALLER" "$tools_dir" || fail "could not install pinned syft/grype scan tools"
  export PATH="$tools_dir:$PATH"
fi
command -v syft >/dev/null 2>&1 || fail "syft is not available on PATH"
command -v grype >/dev/null 2>&1 || fail "grype is not available on PATH"

work="$(mktemp -d "$runner_temp/os-scan-work-$name.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
printf 'ignore: []\n' >"$work/grype.yaml"

export GRYPE_DB_REQUIRE_UPDATE_CHECK=true GRYPE_DB_AUTO_UPDATE=true GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h
scan_rc=0
supplychain image -only-fixed -fail-on high -sbom "$sbom_path" "$image" || scan_rc=$?

# Render active (unexpired) OpenVEX exceptions for this image family, record
# both fixable High/Critical and unfixed findings in JSON + step summary, and
# re-evaluate the fixable-High gate with active unexpired exceptions when any
# apply. Expired exceptions are stripped before OpenVEX rendering so they fail
# the gate again. Fail closed if supplychain exited 0 without producing a
# validated SPDX SBOM or if Grype JSON reporting failed.
report_written=false
if [[ -f "$sbom_path" && ! -L "$sbom_path" ]]; then
  vex_path="$work/exceptions.openvex.json"
  vex_meta="$(python3 -I -B "$POLICY_HELPER" render-vex \
    --image "$name" \
    --sbom "$sbom_path" \
    --exceptions "$EXCEPTIONS_FILE" \
    --output "$vex_path" \
    "${today_args[@]}")" || fail "could not render OpenVEX exceptions"
  statements="$(sed -nE 's/^statements=([0-9]+).*/\1/p' <<<"$vex_meta")"
  [[ -n "$statements" ]] || fail "unexpected render-vex output: $vex_meta"

  grype_vex_args=()
  if [[ "$statements" -gt 0 && -f "$vex_path" ]]; then
    grype_vex_args=(--vex "$vex_path")
  fi

  # Strip any caller-provided GRYPE_* variables so only this script's isolated
  # empty config and database freshness rules apply.
  unset_grype=()
  while IFS='=' read -r env_key _; do
    [[ "$env_key" == GRYPE_* ]] && unset_grype+=(-u "$env_key")
  done < <(env)

  # Collect the complete findings breakdown (fixable High/Critical, excepted,
  # and unfixed) from the exact SBOM with an isolated empty Grype config.
  grype_json="$work/grype.json"
  if env "${unset_grype[@]}" \
      GRYPE_CHECK_FOR_APP_UPDATE=false \
      GRYPE_DB_AUTO_UPDATE=false \
      GRYPE_DB_VALIDATE_BY_HASH_ON_START=true \
      GRYPE_DB_VALIDATE_AGE=true \
      GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h \
      grype --config "$work/grype.yaml" "sbom:$sbom_path" "${grype_vex_args[@]}" -o json >"$grype_json" 2>/dev/null; then
    summary_args=()
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
      summary_args=(--summary "$GITHUB_STEP_SUMMARY")
    fi
    python3 -I -B "$POLICY_HELPER" report \
      --family "$name" \
      --image "$image" \
      --scanner-rev "$EXPECTED_SUPPLYCHAIN" \
      --grype-json "$grype_json" \
      --exceptions "$EXCEPTIONS_FILE" \
      --output "$findings_path" \
      "${summary_args[@]}" \
      "${today_args[@]}" || fail "could not format OS-package scan findings report"
    report_written=true
  fi

  # Re-evaluate the fixable-High/Critical gate with active unexpired OpenVEX
  # statements when any exist for this image, preserving the full database
  # freshness and update-check requirements so an operational DB failure can
  # never be masked by an exception.
  if [[ "$scan_rc" -ne 0 && "$statements" -gt 0 && -f "$vex_path" ]]; then
    vex_rc=0
    env "${unset_grype[@]}" \
      GRYPE_CHECK_FOR_APP_UPDATE=false \
      GRYPE_DB_AUTO_UPDATE=true \
      GRYPE_DB_REQUIRE_UPDATE_CHECK=true \
      GRYPE_DB_VALIDATE_BY_HASH_ON_START=true \
      GRYPE_DB_VALIDATE_AGE=true \
      GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h \
      grype --config "$work/grype.yaml" "sbom:$sbom_path" --only-fixed --fail-on high --vex "$vex_path" >/dev/null || vex_rc=$?
    scan_rc="$vex_rc"
  fi
fi

if [[ "$scan_rc" -eq 0 ]]; then
  [[ "$report_written" == true && -f "$findings_path" && ! -L "$findings_path" ]] ||
    fail "scanner exited 0 without producing a validated SPDX SBOM and findings report"
  now_args=()
  if [[ -n "${IMAGE_SCAN_NOW:-}" ]]; then
    now_args=(--now "$IMAGE_SCAN_NOW")
  fi
  python3 -I -B "$POLICY_HELPER" write-pass-receipt \
    --family "$name" \
    --image "$image" \
    --scanner-rev "$EXPECTED_SUPPLYCHAIN" \
    --findings "$findings_path" \
    --output "$pass_receipt_path" \
    "${now_args[@]}" >/dev/null || fail "could not verify OS-package scan pass receipt"
fi

exit "$scan_rc"
