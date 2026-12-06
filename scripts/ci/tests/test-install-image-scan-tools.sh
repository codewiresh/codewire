#!/usr/bin/env bash
# Offline contract tests for scripts/ci/images/install-image-scan-tools.sh (#5402):
# proves SHA-256 pinning through fetch-pinned.sh, exact version checks,
# in-directory reuse without duplicate downloads, CODEWIRE_TOOL_CACHE reuse
# and corruption recovery, and refusal of tampered archives or symlinks.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly SCRIPT="$ROOT/scripts/ci/images/install-image-scan-tools.sh"

fail() {
  printf '[test-install-image-scan-tools] ERROR: %s\n' "$*" >&2
  exit 1
}

bash -n "$SCRIPT"
[[ -x "$SCRIPT" ]] || fail 'install-image-scan-tools.sh is not executable'

grep -Fq 'scripts/ci/release/fetch-pinned.sh' "$SCRIPT" ||
  fail 'installer does not default to scripts/ci/release/fetch-pinned.sh'
syft_ver="$(sed -nE "s/^readonly SYFT_VERSION='([^']+)'$/\1/p" "$SCRIPT")"
syft_sha="$(sed -nE "s/^readonly SYFT_SHA256='([0-9a-f]{64})'$/\1/p" "$SCRIPT")"
grype_ver="$(sed -nE "s/^readonly GRYPE_VERSION='([^']+)'$/\1/p" "$SCRIPT")"
grype_sha="$(sed -nE "s/^readonly GRYPE_SHA256='([0-9a-f]{64})'$/\1/p" "$SCRIPT")"
[[ -n "$syft_ver" && -n "$syft_sha" && -n "$grype_ver" && -n "$grype_sha" ]] ||
  fail 'installer is missing pinned versions or 64-hex SHA-256 digests'

work="$(mktemp -d "${TMPDIR:-/tmp}/test-install-image-scan-tools.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

# Build a synthetic copy of the installer whose pinned hashes match our
# local synthetic tarballs, so we test real SHA-256 verification and tar
# extraction offline without touching the network.
mkdir -p "$work/src/syft" "$work/src/grype" "$work/tarballs" "$work/tmp"
cat >"$work/src/syft/syft" <<SH
#!/usr/bin/env bash
if [[ "\${1:-}" == --version ]]; then echo "syft $syft_ver"; exit 0; fi
echo "synthetic syft"
SH
cat >"$work/src/grype/grype" <<SH
#!/usr/bin/env bash
if [[ "\${1:-}" == --version ]]; then echo "grype $grype_ver"; exit 0; fi
echo "synthetic grype"
SH
chmod +x "$work/src/syft/syft" "$work/src/grype/grype"
tar -czf "$work/tarballs/syft.tar.gz" -C "$work/src/syft" syft
tar -czf "$work/tarballs/grype.tar.gz" -C "$work/src/grype" grype
fake_syft_sha="$(sha256sum "$work/tarballs/syft.tar.gz" | cut -d' ' -f1)"
fake_grype_sha="$(sha256sum "$work/tarballs/grype.tar.gz" | cut -d' ' -f1)"

patched="$work/install-image-scan-tools.sh"
sed -e "s|$syft_sha|$fake_syft_sha|g" -e "s|$grype_sha|$fake_grype_sha|g" "$SCRIPT" >"$patched"
chmod +x "$patched"

fetch_log="$work/fetch.log"
: >"$fetch_log"
cat >"$work/fake-fetch.sh" <<FETCH
#!/usr/bin/env bash
set -euo pipefail
printf '%s %s\n' "\$1" "\$2" >>"$fetch_log"
case "\$1" in
  *syft_*)
    if [[ "\${TAMPER_SYFT:-0}" == 1 ]]; then
      printf 'tampered\n' >"\$3"
    else
      cp "$work/tarballs/syft.tar.gz" "\$3"
    fi
    ;;
  *grype_*) cp "$work/tarballs/grype.tar.gz" "\$3" ;;
  *) echo "unexpected URL: \$1" >&2; exit 1 ;;
esac
FETCH
chmod +x "$work/fake-fetch.sh"

# 1. Fresh install into DIR fetches both tarballs once and installs exact versions.
dest="$work/tools"
RUNNER_TEMP="$work/tmp" IMAGE_SCAN_TOOLS_FETCHER="$work/fake-fetch.sh" \
  "$patched" "$dest" >/dev/null 2>&1 || fail 'fresh install failed'
[[ "$(wc -l <"$fetch_log")" -eq 2 ]] || fail "expected 2 fetches, got $(wc -l <"$fetch_log")"
[[ "$("$dest/syft" --version)" == "syft $syft_ver" ]] || fail 'installed syft version mismatch'
[[ "$("$dest/grype" --version)" == "grype $grype_ver" ]] || fail 'installed grype version mismatch'

# 2. Second call to the same DIR reuses installed binaries without fetching.
: >"$fetch_log"
RUNNER_TEMP="$work/tmp" IMAGE_SCAN_TOOLS_FETCHER="$work/fake-fetch.sh" \
  "$patched" "$dest" >/dev/null 2>&1 || fail 'reuse install failed'
[[ ! -s "$fetch_log" ]] || fail 'second install into populated DIR still fetched tarballs'

# 3. CODEWIRE_TOOL_CACHE caches tarballs by SHA-256 and recovers from corruption.
cache="$work/cache"
dest2="$work/tools-cached-1"
: >"$fetch_log"
RUNNER_TEMP="$work/tmp" CODEWIRE_TOOL_CACHE="$cache" IMAGE_SCAN_TOOLS_FETCHER="$work/fake-fetch.sh" \
  "$patched" "$dest2" >/dev/null 2>&1 || fail 'cache-populating install failed'
[[ "$(wc -l <"$fetch_log")" -eq 2 ]] || fail 'expected 2 fetches to populate cache'

dest3="$work/tools-cached-2"
: >"$fetch_log"
RUNNER_TEMP="$work/tmp" CODEWIRE_TOOL_CACHE="$cache" IMAGE_SCAN_TOOLS_FETCHER="$work/fake-fetch.sh" \
  "$patched" "$dest3" >/dev/null 2>&1 || fail 'cache-hit install failed'
[[ ! -s "$fetch_log" ]] || fail 'cache hit still called fetcher'

printf 'corrupt\n' >"$cache/syft-${fake_syft_sha}.tar.gz"
dest4="$work/tools-cached-3"
: >"$fetch_log"
RUNNER_TEMP="$work/tmp" CODEWIRE_TOOL_CACHE="$cache" IMAGE_SCAN_TOOLS_FETCHER="$work/fake-fetch.sh" \
  "$patched" "$dest4" >/dev/null 2>&1 || fail 'corrupted cache recovery failed'
[[ "$(wc -l <"$fetch_log")" -eq 1 ]] || fail "expected 1 re-fetch for corrupted syft cache, got $(wc -l <"$fetch_log")"

# 4. Tampered archive fails closed on SHA-256 mismatch.
if RUNNER_TEMP="$work/tmp" TAMPER_SYFT=1 IMAGE_SCAN_TOOLS_FETCHER="$work/fake-fetch.sh" \
    "$patched" "$work/tools-tampered" >/dev/null 2>&1; then
  fail 'tampered syft tarball passed SHA-256 verification'
fi

# 5. Symlinked target directory is refused.
ln -s "$dest" "$work/symlink-dir"
if RUNNER_TEMP="$work/tmp" IMAGE_SCAN_TOOLS_FETCHER="$work/fake-fetch.sh" \
    "$patched" "$work/symlink-dir" >/dev/null 2>&1; then
  fail 'symlinked destination directory was accepted'
fi

echo '[test-install-image-scan-tools] pinned syft/grype install, cache, and tamper checks passed'
