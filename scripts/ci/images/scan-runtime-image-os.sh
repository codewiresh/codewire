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

has_grype_db() {
  local db_dir="$1"
  [[ -d "$db_dir" && ! -L "$db_dir" ]] || return 1
  local db_file=""
  while IFS= read -r -d '' db_file; do
    [[ -f "$db_file" && ! -L "$db_file" && -s "$db_file" ]] && return 0
  done < <(find "$db_dir" -maxdepth 3 -type f -name 'vulnerability.db' -print0 2>/dev/null)
  return 1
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

# syft/stereoscope unpacks full multi-GB OCI layers (such as the workspace
# image) under TMPDIR, and Grype expands its vulnerability database during
# updates; both overflow a small tmpfs /tmp or RUNNER_TEMP (#5402). Keep
# per-scan scanner scratch (cleaned up on EXIT) and the job-scoped Grype DB
# cache on the runner's disk-backed workspace (.tmp), while keeping outputs
# uploaded or consumed by later steps in RUNNER_TEMP.
scratch_root="${IMAGE_SCAN_TMPDIR:-${GITHUB_WORKSPACE:-$ROOT}/.tmp}"
[[ ! -L "$scratch_root" ]] ||
  fail "the image scan scratch root must not be a symbolic link: $scratch_root"
mkdir -p "$scratch_root"
[[ -d "$scratch_root" && ! -L "$scratch_root" ]] ||
  fail "the image scan scratch root is not a regular directory: $scratch_root"

work="$(mktemp -d "$scratch_root/os-scan-work-$name.XXXXXX")"
scan_tmpdir="$work/tmp"
scan_xdg_cache="$work/xdg-cache"
scan_grype_db_cache="$scan_xdg_cache/grype/db"
mkdir -m 0700 "$scan_tmpdir" "$scan_xdg_cache"
mkdir -p "$scan_grype_db_cache"
supplychain_cache_root="${IMAGE_SCAN_SUPPLYCHAIN_CACHE_DIR:-/opt/supplychain/cache}"
supplychain_grype_db_link=""
cleanup_scan_work() {
  if [[ -n "$supplychain_grype_db_link" && -L "$supplychain_grype_db_link" ]]; then
    rm -f -- "$supplychain_grype_db_link"
  fi
  rm -rf -- "$work"
}
trap cleanup_scan_work EXIT
export TMPDIR="$scan_tmpdir" SQLITE_TMPDIR="$scan_tmpdir"
printf 'ignore: []\n' >"$work/grype.yaml"

grype_db_cache="$scratch_root/os-scan-grype-db"
if [[ -e "$grype_db_cache" && -L "$grype_db_cache" ]]; then
  fail "the shared Grype DB cache directory must not be a symbolic link: $grype_db_cache"
fi

# supplychain image strips caller GRYPE_* env vars and forces grype to auto-update
# into $XDG_CACHE_HOME/grype/db. On CI runners, /usr/local/bin/supplychain also
# forces XDG_CACHE_HOME=/opt/supplychain/cache (a small tmpfs). Give every scan
# its own disk-backed XDG_CACHE_HOME, seed it from the caller's pre-warmed DB
# when IMAGE_SCAN_PREWARMED_GRYPE_DB=true, and for non-prewarmed single-image
# scans redirect /opt/supplychain/cache/grype/db to $scan_grype_db_cache so
# supplychain image hydrates onto disk once and follow-up grype calls reuse it.
grype_auto_update=true
grype_require_update_check=true
if [[ "${IMAGE_SCAN_PREWARMED_GRYPE_DB:-false}" == "true" ]]; then
  grype_auto_update=false
  grype_require_update_check=false
  if [[ -d "$grype_db_cache" && -n "$(ls -A "$grype_db_cache" 2>/dev/null)" ]]; then
    # Hardlink the ~4 GB read-only vulnerability.db so parallel workers share
    # one disk copy at zero extra space, then break hardlinks on small mutable
    # metadata files (such as last_update_check) so workers never share a
    # writable inode.
    if ! cp -al "$grype_db_cache/." "$scan_grype_db_cache/" 2>/dev/null; then
      cp -a "$grype_db_cache/." "$scan_grype_db_cache/" ||
        fail "could not seed isolated Grype DB cache from $grype_db_cache"
    else
      while IFS= read -r -d '' meta_file; do
        tmp_copy="${meta_file}.copy.$$"
        cp -p "$meta_file" "$tmp_copy" && mv -f "$tmp_copy" "$meta_file"
      done < <(find "$scan_grype_db_cache" -type f ! -name 'vulnerability.db' -print0)
    fi
  fi
elif [[ -d "$supplychain_cache_root" && ! -L "$supplychain_cache_root" && -w "$supplychain_cache_root" && ! -L "$supplychain_cache_root/grype" && ! -L "$supplychain_cache_root/grype/db" ]]; then
  mkdir -p "$supplychain_cache_root/grype"
  rm -rf -- "$supplychain_cache_root/grype/db"
  ln -s "$scan_grype_db_cache" "$supplychain_cache_root/grype/db"
  supplychain_grype_db_link="$supplychain_cache_root/grype/db"
fi

export XDG_CACHE_HOME="$scan_xdg_cache" \
  GRYPE_DB_CACHE_DIR="$scan_grype_db_cache" \
  GRYPE_DB_REQUIRE_UPDATE_CHECK="$grype_require_update_check" \
  GRYPE_DB_AUTO_UPDATE="$grype_auto_update" \
  GRYPE_DB_VALIDATE_BY_HASH_ON_START=true \
  GRYPE_DB_VALIDATE_AGE=true \
  GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h
scan_rc=0
supplychain image -only-fixed -fail-on high -sbom "$sbom_path" "$image" || scan_rc=$?

# Render active (unexpired) OpenVEX exceptions for this image family, project
# the SPDX SBOM to OS packages for the blocking OS-package gate (per #5402,
# language dependencies and bundled guest VM kernel artifacts are reported
# informationally rather than failing the OS-package gate), record structured
# findings in JSON + step summary, and re-evaluate the fixable-High gate on OS
# packages with active unexpired exceptions when any exceptions or non-OS
# packages are present. Fail closed if supplychain exited 0 without producing a
# validated SPDX SBOM or if Grype JSON reporting failed.
report_written=false
if [[ -f "$sbom_path" && ! -L "$sbom_path" ]]; then
  os_sbom_path="$work/os-only.spdx.json"
  filter_meta="$(python3 -I -B "$POLICY_HELPER" filter-os-sbom \
    --sbom "$sbom_path" \
    --output "$os_sbom_path")" || fail "could not project OS packages from SPDX SBOM"
  non_os_packages="$(sed -nE 's/^os_packages=[0-9]+ non_os_packages=([0-9]+).*/\1/p' <<<"$filter_meta")"
  [[ -n "$non_os_packages" ]] || fail "unexpected filter-os-sbom output: $filter_meta"

  vex_path="$work/exceptions.openvex.json"
  vex_meta="$(python3 -I -B "$POLICY_HELPER" render-vex \
    --image "$name" \
    --sbom "$os_sbom_path" \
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
  # empty config and database freshness rules apply. Reuse this scan's isolated
  # disk-backed Grype DB cache ($scan_grype_db_cache) populated by pre-warm
  # seeding or supplychain image above.
  unset_grype=()
  while IFS='=' read -r env_key _; do
    [[ "$env_key" == GRYPE_* ]] && unset_grype+=(-u "$env_key")
  done < <(env)

  # Reuse the validated DB already present in $scan_grype_db_cache (populated by
  # supplychain image or pre-warm seeding) without triggering a redundant update
  # check or second SQLite hydration in the same scan, while keeping hash and
  # age validation fail-closed.
  followup_grype_auto_update="$grype_auto_update"
  followup_grype_require_update_check="$grype_require_update_check"
  if has_grype_db "$scan_grype_db_cache"; then
    followup_grype_auto_update=false
    followup_grype_require_update_check=false
  fi

  # Collect the complete findings breakdown (OS fixable High/Critical, excepted,
  # unfixed, and informational non-OS findings) from the exact SBOM with an
  # isolated empty Grype config and fresh hash-verified vulnerability DB.
  grype_json="$work/grype.json"
  grype_err="$work/grype-report.err"
  if env "${unset_grype[@]}" \
      GRYPE_CHECK_FOR_APP_UPDATE=false \
      GRYPE_DB_CACHE_DIR="$scan_grype_db_cache" \
      GRYPE_DB_AUTO_UPDATE="$followup_grype_auto_update" \
      GRYPE_DB_REQUIRE_UPDATE_CHECK="$followup_grype_require_update_check" \
      GRYPE_DB_VALIDATE_BY_HASH_ON_START=true \
      GRYPE_DB_VALIDATE_AGE=true \
      GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h \
      grype --config "$work/grype.yaml" "sbom:$sbom_path" "${grype_vex_args[@]}" -o json >"$grype_json" 2>"$grype_err"; then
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
  else
    printf '[scan-runtime-image-os] ERROR: grype JSON report failed for %s\n' "$name" >&2
    cat "$grype_err" >&2 || true
  fi

  # Re-evaluate the fixable-High/Critical OS-package gate against the
  # OS-package-only SBOM (with active unexpired OpenVEX statements when any
  # apply), reusing the already-validated DB in $scan_grype_db_cache while
  # preserving hash and age validation so an operational DB failure can never
  # be masked.
  if [[ "$scan_rc" -ne 0 && ( "$statements" -gt 0 || "$non_os_packages" -gt 0 ) ]]; then
    if has_grype_db "$scan_grype_db_cache"; then
      followup_grype_auto_update=false
      followup_grype_require_update_check=false
    fi
    os_gate_rc=0
    env "${unset_grype[@]}" \
      GRYPE_CHECK_FOR_APP_UPDATE=false \
      GRYPE_DB_CACHE_DIR="$scan_grype_db_cache" \
      GRYPE_DB_AUTO_UPDATE="$followup_grype_auto_update" \
      GRYPE_DB_REQUIRE_UPDATE_CHECK="$followup_grype_require_update_check" \
      GRYPE_DB_VALIDATE_BY_HASH_ON_START=true \
      GRYPE_DB_VALIDATE_AGE=true \
      GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h \
      grype --config "$work/grype.yaml" "sbom:$os_sbom_path" --only-fixed --fail-on high "${grype_vex_args[@]}" >/dev/null || os_gate_rc=$?
    scan_rc="$os_gate_rc"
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
