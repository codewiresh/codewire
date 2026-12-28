#!/usr/bin/env bash
# scripts/ci/images/scan-runtime-image-os.sh with stand-in supplychain and
# grype binaries: proves exact-digest enforcement, pinned sealed scanner,
# fixable-High policy, fresh DB checks, unfixed findings listing without
# failing, unexpired OpenVEX exception acceptance, and expired/wrong-scope
# exception rejection. No network is used.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCAN="$ROOT/scripts/ci/images/scan-runtime-image-os.sh"
POLICY_HELPER="$ROOT/scripts/ci/images/image-os-scan-policy.py"
work="$(mktemp -d "${TMPDIR:-/tmp}/scan-runtime-image-os-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
fail() { echo "[test-scan-runtime-image-os] ERROR: $*" >&2; exit 1; }

bash -n "$SCAN"
python3 -I -B "$POLICY_HELPER" --self-test >/dev/null

mkdir "$work/bin" "$work/temp"
cat >"$work/bin/syft" <<'SYFT'
#!/usr/bin/env bash
if [[ "${1:-}" == --version ]]; then echo "syft 1.45.1"; exit 0; fi
exit 0
SYFT
chmod +x "$work/bin/syft"

cat >"$work/bin/supplychain" <<'STUB'
#!/usr/bin/env bash
# Like the job image's selector: the default unless EXPECTED_SUPPLYCHAIN names a revision.
if [[ "$1" == version ]]; then echo "supplychain ${STUB_VERSION:-${EXPECTED_SUPPLYCHAIN:-ee0abebcd79661e59b02a22688d929dffa4b9506}}"; exit 0; fi
printf '%s\n' "$*" >"$STUB_CALL"
env | grep -E '^(GRYPE_|EXPECTED_SUPPLYCHAIN=|TMPDIR=|SQLITE_TMPDIR=|XDG_CACHE_HOME=)' | sort >"$STUB_ENV"
if [[ -n "${STUB_FORCE_XDG_CACHE_HOME:-}" ]]; then
  export XDG_CACHE_HOME="$STUB_FORCE_XDG_CACHE_HOME"
fi
if [[ -n "${STUB_REQUIRE_SEEDED_DB:-}" ]]; then
  [[ -f "${XDG_CACHE_HOME:-}/grype/db/6/metadata.json" && -f "${XDG_CACHE_HOME:-}/grype/db/6/vulnerability.db" ]] || {
    echo "missing seeded Grype DB under XDG_CACHE_HOME=${XDG_CACHE_HOME:-}" >&2
    exit 18
  }
  stat -c '%i' "${XDG_CACHE_HOME}/grype/db/6/vulnerability.db" >"${STUB_INODE_OUT:?}"
  printf 'mutated-by-%s\n' "${STUB_SCAN_TAG:-scan}" >"${XDG_CACHE_HOME}/grype/db/6/metadata.json"
  printf 'mutated-by-%s\n' "${STUB_SCAN_TAG:-scan}" >"${XDG_CACHE_HOME}/grype/db/6/worker.stamp"
fi
if [[ -n "${STUB_POPULATE_DB:-}" && -n "${XDG_CACHE_HOME:-}" ]]; then
  mkdir -p "${XDG_CACHE_HOME}/grype/db/6"
  printf '{"built":"2026-12-06T06:20:04Z"}\n' >"${XDG_CACHE_HOME}/grype/db/6/metadata.json"
  printf 'fake-sqlite-db\n' >"${XDG_CACHE_HOME}/grype/db/6/vulnerability.db"
fi
if [[ -n "${TMPDIR:-}" && -d "$TMPDIR" ]]; then
  printf 'simulated stereoscope layer unpack\n' >"$TMPDIR/stereoscope-layer.tar"
fi
if [[ -n "${STUB_SBOM_SOURCE:-}" ]]; then
  sbom=""
  for ((i = 1; i <= $#; i++)); do
    if [[ "${!i}" == "-sbom" ]]; then
      next=$((i + 1))
      sbom="${!next}"
      break
    fi
  done
  [[ -n "$sbom" ]] && cp "$STUB_SBOM_SOURCE" "$sbom"
fi
exit "${STUB_EXIT:-0}"
STUB
chmod +x "$work/bin/supplychain"

# Stand-in grype implementing isolated-config verification, DB env assertions,
# JSON report emission, and OpenVEX suppression for CVE-2025-15467 on
# pkg:deb/debian/openssl.
cat >"$work/bin/grype" <<'GRYPE'
#!/usr/bin/env bash
set -euo pipefail
cfg="" vex="" mode="gate" sbom_arg=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --config) cfg="$2"; shift 2 ;;
    --vex) vex="$2"; shift 2 ;;
    -o) mode="$2"; shift 2 ;;
    sbom:*) sbom_arg="${1#sbom:}"; shift ;;
    --only-fixed|--fail-on|high)
      [[ "$1" == "--fail-on" ]] && shift 2 || shift
      ;;
    *) shift ;;
  esac
done
[[ -f "$cfg" && "$(<"$cfg")" == "ignore: []" ]] || { echo "missing isolated grype config" >&2; exit 14; }
[[ "${GRYPE_DB_VALIDATE_BY_HASH_ON_START:-}" == "true" && "${GRYPE_DB_VALIDATE_AGE:-}" == "true" && "${GRYPE_DB_MAX_ALLOWED_BUILT_AGE:-}" == "120h" ]] || {
  echo "missing grype DB freshness env" >&2
  exit 15
}
if [[ "${STUB_PREWARMED:-false}" == "true" || "${STUB_EXPECT_REUSED_DB:-false}" == "true" ]]; then
  [[ "${GRYPE_DB_REQUIRE_UPDATE_CHECK:-}" == "false" && "${GRYPE_DB_AUTO_UPDATE:-}" == "false" && -n "${GRYPE_DB_CACHE_DIR:-}" ]] || {
    echo "missing reused/prewarmed grype DB env (auto_update=${GRYPE_DB_AUTO_UPDATE:-} require_check=${GRYPE_DB_REQUIRE_UPDATE_CHECK:-})" >&2
    exit 17
  }
else
  [[ "${GRYPE_DB_REQUIRE_UPDATE_CHECK:-}" == "true" && "${GRYPE_DB_AUTO_UPDATE:-}" == "true" && -n "${GRYPE_DB_CACHE_DIR:-}" ]] || {
    echo "missing grype DB update-check/cache env (auto_update=${GRYPE_DB_AUTO_UPDATE:-} require_check=${GRYPE_DB_REQUIRE_UPDATE_CHECK:-})" >&2
    exit 17
  }
fi
[[ -z "${GRYPE_INJECTED_OVERRIDE:-}" ]] || { echo "caller GRYPE_* env leaked" >&2; exit 16; }
if [[ -n "${STUB_GRYPE_ENV:-}" ]]; then
  env | grep -E '^(TMPDIR=|SQLITE_TMPDIR=|GRYPE_DB_CACHE_DIR=|GRYPE_DB_AUTO_UPDATE=|GRYPE_DB_REQUIRE_UPDATE_CHECK=|GRYPE_DB_VALIDATE_BY_HASH_ON_START=|GRYPE_DB_VALIDATE_AGE=|GRYPE_DB_MAX_ALLOWED_BUILT_AGE=)' | sort >"$STUB_GRYPE_ENV"
fi
if [[ -n "${STUB_GRYPE_CALLS:-}" ]]; then
  printf 'mode=%s auto_update=%s require_check=%s hash=%s age=%s max_age=%s cache_dir=%s\n' \
    "$mode" \
    "${GRYPE_DB_AUTO_UPDATE:-}" \
    "${GRYPE_DB_REQUIRE_UPDATE_CHECK:-}" \
    "${GRYPE_DB_VALIDATE_BY_HASH_ON_START:-}" \
    "${GRYPE_DB_VALIDATE_AGE:-}" \
    "${GRYPE_DB_MAX_ALLOWED_BUILT_AGE:-}" \
    "${GRYPE_DB_CACHE_DIR:-}" >>"$STUB_GRYPE_CALLS"
fi
if [[ "${STUB_REQUIRE_PRESENT_DB:-false}" == "true" ]]; then
  if ! find "${GRYPE_DB_CACHE_DIR:-}" -maxdepth 3 -type f -name 'vulnerability.db' -size +0c -print -quit 2>/dev/null | grep -q .; then
    echo "failed to load vulnerability db: database does not exist" >&2
    exit 1
  fi
fi
if [[ -n "${STUB_SIMULATE_DB_ERROR:-}" ]]; then
  if [[ -z "${STUB_SIMULATE_DB_ERROR_MODE:-}" || "${STUB_SIMULATE_DB_ERROR_MODE}" == "$mode" ]]; then
    echo "failed to load vulnerability db: simulated ${STUB_SIMULATE_DB_ERROR} database error" >&2
    exit 1
  fi
fi

suppressed=false
if [[ -n "$vex" ]]; then
  if python3 - "$vex" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("@context") == "https://openvex.dev/ns/v0.2.0"
for st in doc.get("statements", []):
    if st.get("vulnerability", {}).get("name") == "CVE-2025-15467" and st.get("status") == "not_affected":
        if any(p.get("@id") == "pkg:deb/debian/openssl" for p in st.get("products", [])):
            raise SystemExit(0)
raise SystemExit(1)
PY
  then
    suppressed=true
  fi
fi

has_fixable="${STUB_HAS_FIXABLE:-1}"
has_non_os="${STUB_HAS_NON_OS:-0}"
sbom_has_non_os=0
if [[ -n "$sbom_arg" && -f "$sbom_arg" ]]; then
  if python3 - "$sbom_arg" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
for p in doc.get("packages", []):
    if p.get("name") in ("linux-kernel", "golang.org/x/net"):
        raise SystemExit(0)
raise SystemExit(1)
PY
  then
    sbom_has_non_os=1
  fi
fi

if [[ "$mode" == "json" ]]; then
  python3 - "$has_fixable" "$suppressed" "$has_non_os" "$sbom_has_non_os" <<'PY'
import json, sys
has_fixable = sys.argv[1] == "1"
suppressed = sys.argv[2] == "true"
has_non_os = sys.argv[3] == "1" and sys.argv[4] == "1"
fixable = {
    "vulnerability": {
        "id": "CVE-2025-15467",
        "severity": "Critical",
        "fix": {"state": "fixed", "versions": ["3.0.18-1~deb12u2"]},
    },
    "artifact": {
        "name": "openssl",
        "type": "deb",
        "version": "3.0.17-1~deb12u2",
        "purl": "pkg:deb/debian/openssl@3.0.17-1~deb12u2?arch=amd64&distro=debian-12",
    },
}
unfixed = {
    "vulnerability": {
        "id": "CVE-2026-107496",
        "severity": "High",
        "fix": {"state": "not-fixed", "versions": []},
    },
    "artifact": {
        "name": "openssl",
        "type": "deb",
        "version": "3.0.17-1~deb12u2",
        "purl": "pkg:deb/debian/openssl@3.0.17-1~deb12u2?arch=amd64&distro=debian-12",
    },
}
matches = [unfixed]
ignored = []
if has_fixable:
    if suppressed:
        ignored.append(fixable)
    else:
        matches.insert(0, fixable)
if has_non_os:
    matches.append({
        "vulnerability": {
            "id": "CVE-2026-98432",
            "severity": "Critical",
            "fix": {"state": "fixed", "versions": ["6.18.56"]},
        },
        "artifact": {
            "name": "linux-kernel",
            "type": "UnknownPackage",
            "version": "6.18.48-codewire5",
        },
    })
    matches.append({
        "vulnerability": {
            "id": "GO-2026-6612",
            "severity": "Critical",
            "fix": {"state": "fixed", "versions": ["0.60.0"]},
        },
        "artifact": {
            "name": "golang.org/x/net",
            "type": "go-module",
            "version": "v0.55.0",
            "purl": "pkg:golang/golang.org/x/net@v0.55.0",
        },
    })
print(json.dumps({
    "descriptor": {"db": {"status": {"built": "2026-12-06T06:20:04Z"}}},
    "matches": matches,
    "ignoredMatches": ignored,
}))
PY
  exit 0
fi

if [[ "$has_fixable" == "1" && "$suppressed" != "true" ]]; then
  exit 2
fi
if [[ "$has_non_os" == "1" && "$sbom_has_non_os" == "1" ]]; then
  exit 2
fi
exit 0
GRYPE
chmod +x "$work/bin/grype"

pinned="$(sed -nE 's/^readonly EXPECTED_SUPPLYCHAIN=([0-9a-f]{40})$/\1/p' "$SCAN")"
[[ -n "$pinned" ]] || fail "the scanner pin is not one full commit"
digest="registry.example.com/codewire/dashboard@sha256:$(printf '%064d' 1)"
egress_digest="registry.example.com/codewire/egress@sha256:$(printf '%064d' 2)"

mkdir -p "$work/workspace"
scan() {
  PATH="$work/bin:$PATH" RUNNER_TEMP="$work/temp" GITHUB_WORKSPACE="$work/workspace" \
    TMPDIR="/tmp" STUB_CALL="$work/call" STUB_ENV="$work/env" STUB_GRYPE_ENV="$work/grype-env" \
    IMAGE_SCAN_NOW="${IMAGE_SCAN_NOW:-2026-12-06T15:00:00Z}" \
    env ${version:+STUB_VERSION="$version"} "$SCAN" "$@"
}

# Synthetic SPDX SBOM carrying openssl 3.0.17-1~deb12u2.
cat >"$work/sample.spdx.json" <<'SBOM'
{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "packages": [
    {
      "name": "openssl",
      "versionInfo": "3.0.17-1~deb12u2",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:deb/debian/openssl@3.0.17-1~deb12u2?arch=amd64&distro=debian-12"
        }
      ]
    }
  ]
}
SBOM

# 1. Baseline stubbed call with clean SBOM: exact CLI, pinned scanner, DB freshness, pass receipt emitted.
STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=0 scan dashboard "$digest" >/dev/null
[[ "$(<"$work/call")" == "image -only-fixed -fail-on high -sbom $work/temp/os-scan-dashboard.spdx.json $digest" ]] ||
  fail "the scan call is not the fixable-High scan of the digest: $(<"$work/call")"
grep -qx 'GRYPE_DB_REQUIRE_UPDATE_CHECK=true' "$work/env" && grep -qx 'GRYPE_DB_AUTO_UPDATE=true' "$work/env" &&
  grep -qx 'GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h' "$work/env" || fail "the database freshness checks are not set"
grep -qx "EXPECTED_SUPPLYCHAIN=$pinned" "$work/env" || fail "the scanner does not run the pinned sealed version"
supplychain_tmpdir="$(sed -nE 's/^TMPDIR=(.+)$/\1/p' "$work/env")"
supplychain_sqlite_tmpdir="$(sed -nE 's/^SQLITE_TMPDIR=(.+)$/\1/p' "$work/env")"
supplychain_xdg="$(sed -nE 's/^XDG_CACHE_HOME=(.+)$/\1/p' "$work/env")"
grype_tmpdir="$(sed -nE 's/^TMPDIR=(.+)$/\1/p' "$work/grype-env")"
grype_sqlite_tmpdir="$(sed -nE 's/^SQLITE_TMPDIR=(.+)$/\1/p' "$work/grype-env")"
grype_db_dir="$(sed -nE 's/^GRYPE_DB_CACHE_DIR=(.+)$/\1/p' "$work/grype-env")"
[[ "$supplychain_tmpdir" == "$work/workspace/.tmp/os-scan-work-dashboard."*"/tmp" ]] ||
  fail "supplychain/syft TMPDIR did not use workspace disk scratch: $supplychain_tmpdir"
[[ "$supplychain_sqlite_tmpdir" == "$supplychain_tmpdir" ]] ||
  fail "supplychain SQLITE_TMPDIR differed from TMPDIR: $supplychain_sqlite_tmpdir vs $supplychain_tmpdir"
[[ "$supplychain_xdg" == "$(dirname "$supplychain_tmpdir")/xdg-cache" ]] ||
  fail "supplychain XDG_CACHE_HOME was not isolated inside per-scan scratch: $supplychain_xdg"
[[ "$grype_tmpdir" == "$supplychain_tmpdir" ]] ||
  fail "grype TMPDIR differed from supplychain TMPDIR: $grype_tmpdir vs $supplychain_tmpdir"
[[ "$grype_sqlite_tmpdir" == "$supplychain_tmpdir" ]] ||
  fail "grype SQLITE_TMPDIR differed from TMPDIR: $grype_sqlite_tmpdir vs $supplychain_tmpdir"
[[ "$grype_db_dir" == "$supplychain_xdg/grype/db" ]] ||
  fail "GRYPE_DB_CACHE_DIR did not match isolated XDG_CACHE_HOME/grype/db: $grype_db_dir vs $supplychain_xdg/grype/db"
[[ ! -e "$supplychain_tmpdir" && ! -e "$(dirname "$supplychain_tmpdir")" ]] ||
  fail "per-scan scratch directory was not cleaned up on exit: $supplychain_tmpdir"
python3 - "$work/temp/os-scan-dashboard-pass.json" "$digest" "$pinned" <<'PY' || fail "pass receipt mismatch"
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc == {
    "schema_version": 1,
    "status": "pass",
    "family": "dashboard",
    "image": sys.argv[2],
    "scanner_revision": sys.argv[3],
    "db_built": "2026-12-06T06:20:04Z",
}, doc
PY

# 1b. Fail closed if supplychain exits 0 without producing a validated SBOM.
rm -f "$work/temp/os-scan-dashboard.spdx.json"
if scan dashboard "$digest" >/dev/null 2>&1; then
  fail "scan passed when supplychain produced no SBOM"
fi
[[ ! -e "$work/temp/os-scan-dashboard-pass.json" ]] ||
  fail "pass receipt was written or left behind after missing-SBOM failure"

if STUB_EXIT=1 scan dashboard "$digest" >/dev/null 2>&1; then fail "a failing scan passed"; fi
failed_tmpdir="$(sed -nE 's/^TMPDIR=(.+)$/\1/p' "$work/env")"
[[ "$failed_tmpdir" == "$work/workspace/.tmp/os-scan-work-dashboard."*"/tmp" && ! -e "$(dirname "$failed_tmpdir")" ]] ||
  fail "per-scan scratch directory leaked after a failing scan: $failed_tmpdir"
rm -f "$work/call"
mkdir -p "$work/real-scratch"
ln -s "$work/real-scratch" "$work/symlink-scratch"
if IMAGE_SCAN_TMPDIR="$work/symlink-scratch" scan dashboard "$digest" >/dev/null 2>&1; then
  fail "a symlinked IMAGE_SCAN_TMPDIR was accepted"
fi
[[ ! -e "$work/call" ]] || fail "a symlinked IMAGE_SCAN_TMPDIR still ran the scanner"
STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=0 \
  IMAGE_SCAN_TMPDIR="$work/real-scratch" scan dashboard "$digest" >/dev/null ||
  fail "explicit IMAGE_SCAN_TMPDIR failed"
override_tmpdir="$(sed -nE 's/^TMPDIR=(.+)$/\1/p' "$work/env")"
[[ "$override_tmpdir" == "$work/real-scratch/os-scan-work-dashboard."*"/tmp" && ! -e "$(dirname "$override_tmpdir")" ]] ||
  fail "IMAGE_SCAN_TMPDIR override was not respected or cleaned up: $override_tmpdir"
rm -f "$work/call"
for reference in registry.example.com/codewire/dashboard:latest "registry.example.com/codewire/dashboard@sha256:abc" \
    "https://registry.example.com/codewire/dashboard@sha256:$(printf '%064d' 1)"; do
  if scan dashboard "$reference" >/dev/null 2>&1; then fail "a non-digest reference was scanned: $reference"; fi
done
if scan 'Dash board' "$digest" >/dev/null 2>&1; then fail "a malformed name was accepted"; fi
if version="$(printf '%040d' 0)" scan dashboard "$digest" >/dev/null 2>&1; then fail "another scanner version was used"; fi
[[ ! -e "$work/call" ]] || fail "a refused call still ran the scanner"

# 2. Unfixed findings only: scan PASSES, lists unfixed findings in JSON + step summary, writes pass receipt.
summary="$work/summary.md"
: >"$summary"
GRYPE_INJECTED_OVERRIDE=bad STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=0 STUB_EXIT=0 \
  GITHUB_STEP_SUMMARY="$summary" IMAGE_SCAN_TODAY=2026-12-06 \
  scan egress "$egress_digest" >"$work/unfixed.out" 2>"$work/unfixed.err" ||
  fail "an image with only unfixed findings failed: $(<"$work/unfixed.err")"
python3 - "$work/temp/os-scan-egress-findings.json" "$egress_digest" <<'PY' || fail "unfixed findings JSON mismatch"
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data["family"] == "egress" and data["image"] == sys.argv[2]
assert data["fixable_high_or_critical"] == []
assert len(data["unfixed"]) == 1
assert data["unfixed"][0]["vulnerability"] == "CVE-2026-107496"
assert data["unfixed"][0]["package"] == "openssl"
assert data["unfixed"][0]["installed_version"] == "3.0.17-1~deb12u2"
assert data["unfixed"][0]["severity"] == "High"
PY
grep -Fq 'CVE-2026-107496' "$summary" || fail "unfixed finding was not written to GITHUB_STEP_SUMMARY"
[[ -f "$work/temp/os-scan-egress-pass.json" ]] || fail "pass receipt was not written for unfixed-only pass"

# 3. Fixable Critical finding with no exception: FAILS, removes any prior pass receipt, and names image, package, fixed version.
if STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=1 STUB_EXIT=3 \
    IMAGE_SCAN_TODAY=2026-12-06 \
    scan egress "$egress_digest" >"$work/fixable.out" 2>"$work/fixable.err"; then
  fail "a fixable Critical finding passed without an exception"
fi
[[ ! -e "$work/temp/os-scan-egress-pass.json" ]] ||
  fail "stale pass receipt remained after fixable Critical failure"
grep -Fq "$egress_digest" "$work/fixable.err" &&
  grep -Fq 'openssl' "$work/fixable.err" &&
  grep -Fq '3.0.18-1~deb12u2' "$work/fixable.err" ||
  fail "failure output did not name image, package, and fixed version: $(<"$work/fixable.err")"

# 4. Same image with an unexpired exception for egress/openssl: PASSES via OpenVEX.
cat >"$work/exc-active.json" <<'JSON'
{
  "schema_version": 1,
  "exceptions": [
    {
      "vulnerability": "CVE-2025-15467",
      "image": "egress",
      "package": "openssl",
      "reason": "Temporarily accepted while Debian security mirror rebuild completes.",
      "expires": "2027-01-15",
      "issue": "#5402"
    }
  ]
}
JSON
STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=1 STUB_EXIT=3 \
  IMAGE_VULN_EXCEPTIONS_FILE="$work/exc-active.json" IMAGE_SCAN_TODAY=2026-12-06 \
  scan egress "$egress_digest" >"$work/exc.out" 2>"$work/exc.err" ||
  fail "an unexpired reviewed exception did not pass the scan: $(<"$work/exc.err")"
python3 - "$work/temp/os-scan-egress-findings.json" <<'PY' || fail "excepted finding not recorded in report JSON"
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data["fixable_high_or_critical"] == []
assert len(data["excepted"]) == 1 and data["excepted"][0]["vulnerability"] == "CVE-2025-15467"
assert data["excepted"][0]["expires"] == "2027-01-15"
PY

# 5. Same exception after its expiry date: FAILS again.
if STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=1 STUB_EXIT=3 \
    IMAGE_VULN_EXCEPTIONS_FILE="$work/exc-active.json" IMAGE_SCAN_TODAY=2027-01-16 \
    scan egress "$egress_digest" >"$work/expired.out" 2>"$work/expired.err"; then
  fail "an expired exception still passed the scan"
fi
grep -Fq 'EXPIRED exception ignored' "$work/expired.err" ||
  fail "expired exception was not reported on stderr"

# 6. Active exception scoped to another image (egress) does NOT suppress dashboard: FAILS.
if STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=1 STUB_EXIT=3 \
    IMAGE_VULN_EXCEPTIONS_FILE="$work/exc-active.json" IMAGE_SCAN_TODAY=2026-12-06 \
    scan dashboard "$digest" >/dev/null 2>&1; then
  fail "an exception for egress suppressed a finding on dashboard"
fi

# 7. Malformed exceptions file fails closed before invoking the scanner.
printf '{"schema_version": 99}\n' >"$work/exc-bad.json"
rm -f "$work/call"
if IMAGE_VULN_EXCEPTIONS_FILE="$work/exc-bad.json" scan dashboard "$digest" >/dev/null 2>&1; then
  fail "a malformed exceptions file was accepted"
fi
[[ ! -e "$work/call" ]] || fail "a malformed exceptions file still ran the scanner"

# 8. When syft/grype are absent from PATH, scan-runtime-image-os.sh invokes
# IMAGE_SCAN_TOOLS_INSTALLER into $RUNNER_TEMP/os-scan-tools and succeeds.
mkdir -p "$work/bin-no-tools"
cp "$work/bin/supplychain" "$work/bin-no-tools/supplychain"
installer_log="$work/installer.log"
cat >"$work/stub-installer.sh" <<INST
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$1" >>"$installer_log"
mkdir -p "\$1"
cp "$work/bin/syft" "\$1/syft"
cp "$work/bin/grype" "\$1/grype"
INST
chmod +x "$work/stub-installer.sh"
PATH="$work/bin-no-tools:/usr/bin:/bin" RUNNER_TEMP="$work/temp" GITHUB_WORKSPACE="$work/workspace" \
  STUB_CALL="$work/call" STUB_ENV="$work/env" \
  STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=0 \
  IMAGE_SCAN_NOW=2026-12-06T15:00:00Z \
  IMAGE_SCAN_TOOLS_INSTALLER="$work/stub-installer.sh" \
  "$SCAN" dashboard "$digest" >/dev/null ||
  fail "tool bootstrap path failed when syft/grype were absent from PATH"
[[ "$(cat "$installer_log")" == "$work/temp/os-scan-tools" ]] ||
  fail "installer was not invoked with \$RUNNER_TEMP/os-scan-tools"

# 9. Non-OS findings (bundled guest kernel binary + go-module) without any OS
# fixable High/Critical: PASSES the OS-package gate via OS-only SBOM projection,
# writes a verified pass receipt, and lists non-OS findings informationally in
# JSON + GITHUB_STEP_SUMMARY.
cat >"$work/mixed.spdx.json" <<'SBOM'
{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "packages": [
    {
      "name": "openssl",
      "SPDXID": "SPDXRef-Package-deb-openssl",
      "versionInfo": "3.0.18-1~deb12u2",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:deb/debian/openssl@3.0.18-1~deb12u2?arch=amd64&distro=debian-12"
        }
      ]
    },
    {
      "name": "linux-kernel",
      "SPDXID": "SPDXRef-Package-linux-kernel",
      "versionInfo": "6.18.48-codewire5",
      "externalRefs": []
    },
    {
      "name": "golang.org/x/net",
      "SPDXID": "SPDXRef-Package-go-net",
      "versionInfo": "v0.55.0",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:golang/golang.org/x/net@v0.55.0"
        }
      ]
    }
  ]
}
SBOM
mixed_summary="$work/mixed-summary.md"
: >"$mixed_summary"
STUB_SBOM_SOURCE="$work/mixed.spdx.json" STUB_HAS_FIXABLE=0 STUB_HAS_NON_OS=1 STUB_EXIT=3 \
  GITHUB_STEP_SUMMARY="$mixed_summary" IMAGE_SCAN_TODAY=2026-12-06 \
  scan pod-runtime "$digest" >"$work/mixed.out" 2>"$work/mixed.err" ||
  fail "image with only non-OS findings failed the OS-package gate: $(<"$work/mixed.err")"
[[ -f "$work/temp/os-scan-pod-runtime-pass.json" ]] ||
  fail "pass receipt missing when only non-OS findings were present"
python3 - "$work/temp/os-scan-pod-runtime-findings.json" <<'PY' || fail "non-OS informational findings mismatch"
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data["fixable_high_or_critical"] == []
pkgs = {row["package"] for row in data["non_os_informational"]}
assert pkgs == {"linux-kernel", "golang.org/x/net"}, pkgs
PY
grep -Fq 'linux-kernel' "$mixed_summary" && grep -Fq 'golang.org/x/net' "$mixed_summary" ||
  fail "non-OS findings were not summarized in GITHUB_STEP_SUMMARY"

# 9b. Mixed SBOM that ALSO has a fixable OS-package High/Critical finding STILL FAILS.
if STUB_SBOM_SOURCE="$work/mixed.spdx.json" STUB_HAS_FIXABLE=1 STUB_HAS_NON_OS=1 STUB_EXIT=3 \
    IMAGE_SCAN_TODAY=2026-12-06 \
    scan pod-runtime "$digest" >/dev/null 2>&1; then
  fail "mixed SBOM with a fixable OS-package Critical finding unexpectedly passed"
fi
[[ ! -e "$work/temp/os-scan-pod-runtime-pass.json" ]] ||
  fail "pass receipt remained after mixed-SBOM OS-package failure"

# 10. Parallel scans with IMAGE_SCAN_PREWARMED_GRYPE_DB=true seed isolated
# per-scan XDG_CACHE_HOME/grype/db directories from the single pre-warmed cache,
# never write to the caller's shared XDG_CACHE_HOME (e.g. /opt/supplychain/cache),
# and never mutate the shared pre-warmed cache or each other's DB directories.
mkdir -p "$work/workspace/.tmp/os-scan-grype-db/6" "$work/shared-xdg"
printf '{"built":"2026-12-06T06:20:04Z"}\n' >"$work/workspace/.tmp/os-scan-grype-db/6/metadata.json"
printf 'fake-sqlite-db\n' >"$work/workspace/.tmp/os-scan-grype-db/6/vulnerability.db"
shared_db_inode="$(stat -c '%i' "$work/workspace/.tmp/os-scan-grype-db/6/vulnerability.db")"
(
  XDG_CACHE_HOME="$work/shared-xdg" IMAGE_SCAN_PREWARMED_GRYPE_DB=true STUB_PREWARMED=true \
    STUB_REQUIRE_SEEDED_DB=1 STUB_SCAN_TAG=mesh STUB_INODE_OUT="$work/inode-mesh" \
    STUB_SBOM_SOURCE="$work/sample.spdx.json" \
    STUB_HAS_FIXABLE=0 PATH="$work/bin:$PATH" RUNNER_TEMP="$work/temp" \
    GITHUB_WORKSPACE="$work/workspace" TMPDIR="/tmp" \
    STUB_CALL="$work/call-mesh" STUB_ENV="$work/env-mesh" STUB_GRYPE_ENV="$work/grype-env-mesh" \
    IMAGE_SCAN_NOW=2026-12-06T15:00:00Z "$SCAN" mesh "$digest" >/dev/null
) &
pid_mesh=$!
(
  XDG_CACHE_HOME="$work/shared-xdg" IMAGE_SCAN_PREWARMED_GRYPE_DB=true STUB_PREWARMED=true \
    STUB_REQUIRE_SEEDED_DB=1 STUB_SCAN_TAG=services STUB_INODE_OUT="$work/inode-services" \
    STUB_SBOM_SOURCE="$work/sample.spdx.json" \
    STUB_HAS_FIXABLE=0 PATH="$work/bin:$PATH" RUNNER_TEMP="$work/temp" \
    GITHUB_WORKSPACE="$work/workspace" TMPDIR="/tmp" \
    STUB_CALL="$work/call-services" STUB_ENV="$work/env-services" STUB_GRYPE_ENV="$work/grype-env-services" \
    IMAGE_SCAN_NOW=2026-12-06T15:00:00Z "$SCAN" services "$egress_digest" >/dev/null
) &
pid_services=$!
wait "$pid_mesh" || fail "parallel pre-warmed mesh scan failed"
wait "$pid_services" || fail "parallel pre-warmed services scan failed"
mesh_xdg="$(sed -nE 's/^XDG_CACHE_HOME=(.+)$/\1/p' "$work/env-mesh")"
services_xdg="$(sed -nE 's/^XDG_CACHE_HOME=(.+)$/\1/p' "$work/env-services")"
[[ -n "$mesh_xdg" && -n "$services_xdg" && "$mesh_xdg" != "$services_xdg" ]] ||
  fail "parallel scans did not get distinct XDG_CACHE_HOME dirs: mesh=$mesh_xdg services=$services_xdg"
[[ "$mesh_xdg" != "$work/shared-xdg" && "$services_xdg" != "$work/shared-xdg" ]] ||
  fail "parallel scan inherited shared XDG_CACHE_HOME instead of isolating it"
[[ "$(<"$work/inode-mesh")" == "$shared_db_inode" && "$(<"$work/inode-services")" == "$shared_db_inode" ]] ||
  fail "parallel scans did not hardlink vulnerability.db from pre-warmed cache (would duplicate ~4 GB per worker)"
[[ "$(<"$work/workspace/.tmp/os-scan-grype-db/6/metadata.json")" == '{"built":"2026-12-06T06:20:04Z"}' ]] ||
  fail "parallel scan mutated shared metadata.json in pre-warmed cache"
[[ ! -e "$work/workspace/.tmp/os-scan-grype-db/6/worker.stamp" ]] ||
  fail "parallel scan mutated the shared pre-warmed Grype DB cache"
[[ -z "$(ls -A "$work/shared-xdg")" ]] ||
  fail "parallel scan wrote into caller's shared XDG_CACHE_HOME"

# 11. Non-prewarmed single-image scan where supplychain image populates
# $XDG_CACHE_HOME/grype/db/6/vulnerability.db: follow-up grype JSON-report and
# OS-only re-evaluation calls must reuse that exact validated DB with
# GRYPE_DB_AUTO_UPDATE=false and GRYPE_DB_REQUIRE_UPDATE_CHECK=false (avoiding
# a second DB download/hydration) while keeping hash and age checks enabled.
grype_calls="$work/grype-reuse-calls.log"
: >"$grype_calls"
STUB_POPULATE_DB=1 STUB_EXPECT_REUSED_DB=true STUB_REQUIRE_PRESENT_DB=true \
  STUB_GRYPE_CALLS="$grype_calls" STUB_SBOM_SOURCE="$work/mixed.spdx.json" \
  STUB_HAS_FIXABLE=0 STUB_HAS_NON_OS=1 STUB_EXIT=3 IMAGE_SCAN_TODAY=2026-12-06 \
  scan metal-worker "$digest" >"$work/reuse.out" 2>"$work/reuse.err" ||
  fail "follow-up grype calls did not reuse the DB populated by supplychain image: $(<"$work/reuse.err")"
grep -qx 'GRYPE_DB_AUTO_UPDATE=true' "$work/env" ||
  fail "supplychain image did not run with auto-update enabled on a non-prewarmed scan"
grep -qx 'GRYPE_DB_REQUIRE_UPDATE_CHECK=true' "$work/env" ||
  fail "supplychain image did not run with update checks enabled on a non-prewarmed scan"
reuse_xdg="$(sed -nE 's/^XDG_CACHE_HOME=(.+)$/\1/p' "$work/env")"
[[ "$(wc -l <"$grype_calls")" -eq 2 ]] ||
  fail "expected 2 follow-up grype calls (json + gate), got: $(<"$grype_calls")"
grep -qx "mode=json auto_update=false require_check=false hash=true age=true max_age=120h cache_dir=$reuse_xdg/grype/db" "$grype_calls" ||
  fail "JSON-report grype call did not reuse validated DB with auto-update disabled: $(<"$grype_calls")"
grep -qx "mode=gate auto_update=false require_check=false hash=true age=true max_age=120h cache_dir=$reuse_xdg/grype/db" "$grype_calls" ||
  fail "OS-only re-evaluation grype call did not reuse validated DB with auto-update disabled: $(<"$grype_calls")"
[[ -f "$work/temp/os-scan-metal-worker-pass.json" ]] ||
  fail "pass receipt missing after DB-reusing scan"

# 11b. Corrupt or stale DB in $scan_grype_db_cache must still fail closed on
# both the JSON-report call and the OS-only re-evaluation call, leaving no pass receipt.
for db_err in corrupt stale; do
  if STUB_POPULATE_DB=1 STUB_EXPECT_REUSED_DB=true STUB_SIMULATE_DB_ERROR="$db_err" \
      STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=0 STUB_EXIT=0 \
      scan metal-worker "$digest" >/dev/null 2>&1; then
    fail "scan unexpectedly passed when grype rejected a $db_err DB during JSON reporting"
  fi
  [[ ! -e "$work/temp/os-scan-metal-worker-pass.json" ]] ||
    fail "pass receipt remained after $db_err DB failure in JSON reporting"
done
if STUB_POPULATE_DB=1 STUB_EXPECT_REUSED_DB=true STUB_SIMULATE_DB_ERROR=stale \
    STUB_SIMULATE_DB_ERROR_MODE=gate STUB_SBOM_SOURCE="$work/mixed.spdx.json" \
    STUB_HAS_FIXABLE=0 STUB_HAS_NON_OS=1 STUB_EXIT=3 IMAGE_SCAN_TODAY=2026-12-06 \
    scan metal-worker "$digest" >/dev/null 2>&1; then
  fail "scan unexpectedly passed when grype rejected a stale DB during OS-only re-evaluation"
fi
[[ ! -e "$work/temp/os-scan-metal-worker-pass.json" ]] ||
  fail "pass receipt remained after stale DB failure in OS-only re-evaluation"

# 11c. Missing DB in prewarmed mode (empty cache dir) must fail closed without
# attempting auto-update and leave no pass receipt.
rm -rf "$work/workspace/.tmp/os-scan-grype-db"
mkdir -p "$work/workspace/.tmp/os-scan-grype-db"
if IMAGE_SCAN_PREWARMED_GRYPE_DB=true STUB_PREWARMED=true STUB_REQUIRE_PRESENT_DB=true \
    STUB_SBOM_SOURCE="$work/sample.spdx.json" STUB_HAS_FIXABLE=0 STUB_EXIT=0 \
    scan metal-worker "$digest" >/dev/null 2>&1; then
  fail "prewarmed scan unexpectedly passed with a missing Grype DB"
fi
[[ ! -e "$work/temp/os-scan-metal-worker-pass.json" ]] ||
  fail "pass receipt remained after missing-DB failure in prewarmed mode"

# 11d. Missing DB in non-prewarmed mode (supplychain did not populate cache)
# still fails closed if grype cannot load/update a valid DB.
if STUB_REQUIRE_PRESENT_DB=true STUB_SBOM_SOURCE="$work/sample.spdx.json" \
    STUB_HAS_FIXABLE=0 STUB_EXIT=0 \
    scan metal-worker "$digest" >/dev/null 2>&1; then
  fail "non-prewarmed scan unexpectedly passed when Grype DB was missing"
fi
[[ ! -e "$work/temp/os-scan-metal-worker-pass.json" ]] ||
  fail "pass receipt remained after missing-DB failure in non-prewarmed mode"

# 12. When the sealed supplychain wrapper forces XDG_CACHE_HOME to its fixed
# cache root (e.g. /opt/supplychain/cache), a non-prewarmed single-image scan
# redirects <cache_root>/grype/db to its disk-backed $scan_grype_db_cache so
# supplychain image hydrates once onto disk, follow-up grype calls reuse that
# validated DB without re-downloading, and the symlink is removed on EXIT.
fake_sc_cache="$work/fake-supplychain-cache"
mkdir -p "$fake_sc_cache"
grype_sc_calls="$work/grype-sc-redirect-calls.log"
: >"$grype_sc_calls"
IMAGE_SCAN_SUPPLYCHAIN_CACHE_DIR="$fake_sc_cache" \
  STUB_FORCE_XDG_CACHE_HOME="$fake_sc_cache" \
  STUB_POPULATE_DB=1 STUB_EXPECT_REUSED_DB=true STUB_REQUIRE_PRESENT_DB=true \
  STUB_GRYPE_CALLS="$grype_sc_calls" STUB_SBOM_SOURCE="$work/mixed.spdx.json" \
  STUB_HAS_FIXABLE=0 STUB_HAS_NON_OS=1 STUB_EXIT=3 IMAGE_SCAN_TODAY=2026-12-06 \
  scan metal-worker "$digest" >"$work/sc-redirect.out" 2>"$work/sc-redirect.err" ||
  fail "single-image scan did not redirect forced supplychain cache root to disk-backed DB: $(<"$work/sc-redirect.err")"
[[ "$(wc -l <"$grype_sc_calls")" -eq 2 ]] ||
  fail "expected 2 follow-up grype calls reusing redirected DB, got: $(<"$grype_sc_calls")"
[[ ! -e "$fake_sc_cache/grype/db" && ! -L "$fake_sc_cache/grype/db" ]] ||
  fail "redirect symlink at $fake_sc_cache/grype/db was not cleaned up on EXIT"
[[ -f "$work/temp/os-scan-metal-worker-pass.json" ]] ||
  fail "pass receipt missing after redirected supplychain cache scan"

echo '[test-scan-runtime-image-os] digest-only, pinned scanner, tool bootstrap, pass receipt, fixable-High OS gate, non-OS reporting, unfixed listing, OpenVEX expiry, parallel DB isolation, DB reuse, and supplychain cache redirect passed'
