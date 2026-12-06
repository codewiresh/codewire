#!/usr/bin/env bash
# Install SHA-256-pinned Syft and Grype binaries for OS-package image scans
# (codewire#5402) until the CI runner image seals them beside supplychain.
#
# Pins (both published 2026-06-05, verified against upstream checksums.txt):
#   - syft  1.45.1  (linux_amd64)
#   - grype 0.114.0 (linux_amd64)
#
# Usage: install-image-scan-tools.sh DIR
# Installs DIR/syft and DIR/grype and verifies their exact versions. Reuses
# already-installed exact binaries in DIR (so multiple image scans in one job
# download nothing twice) and optional CODEWIRE_TOOL_CACHE tarballs checked by
# SHA-256 on every use.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly FETCH_PINNED="${IMAGE_SCAN_TOOLS_FETCHER:-$ROOT/scripts/ci/release/fetch-pinned.sh}"

readonly SYFT_VERSION='1.45.1'
readonly SYFT_URL="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz"
readonly SYFT_SHA256='20c84195e24927f50a3b2269946be51f4c4abc9d2f145fee7388b4199149f716'

readonly GRYPE_VERSION='0.114.0'
readonly GRYPE_URL="https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz"
readonly GRYPE_SHA256='edda0968d8827daab01d32b3cd7de192ae0915005e7bbfcfef9e68e79bc43343'

die() {
  printf '[install-image-scan-tools] ERROR: %s\n' "$*" >&2
  exit 1
}

[[ $# -eq 1 ]] || die 'usage: install-image-scan-tools.sh DIR'
dir="$1"
[[ -n "$dir" ]] || die 'usage: install-image-scan-tools.sh DIR'
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]] || die 'the pins are Linux x86_64 builds'
[[ ! -L "$dir" ]] || die "target directory must not be a symlink: $dir"
mkdir -p "$dir"
[[ -d "$dir" && ! -L "$dir" ]] || die "target directory is invalid: $dir"

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/image-scan-tools.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

version_matches() {
  local bin="$1" expected="$2" actual=''
  [[ -f "$bin" && -x "$bin" && ! -L "$bin" ]] || return 1
  actual="$("$bin" --version 2>/dev/null | head -n 1 || true)"
  [[ "$actual" == "$expected" ]]
}

install_one() {
  local name="$1" version="$2" url="$3" sha256="$4"
  local expected="${name} ${version}"
  local dest="$dir/$name"
  if version_matches "$dest" "$expected"; then
    return 0
  fi

  local tarball="$work/${name}.tar.gz"
  if [[ -n "${CODEWIRE_TOOL_CACHE:-}" ]]; then
    [[ ! -L "$CODEWIRE_TOOL_CACHE" ]] || die "CODEWIRE_TOOL_CACHE must not be a symlink"
    mkdir -p "$CODEWIRE_TOOL_CACHE"
    local cached="$CODEWIRE_TOOL_CACHE/${name}-${sha256}.tar.gz"
    if [[ -f "$cached" && ! -L "$cached" ]] &&
        [[ "$(sha256sum "$cached" | cut -d' ' -f1)" == "$sha256" ]]; then
      cp -- "$cached" "$tarball"
    else
      rm -f -- "$cached"
      "$FETCH_PINNED" "$url" "$sha256" "$tarball" >&2
      if cp -- "$tarball" "$cached.partial.$$"; then
        mv -f -- "$cached.partial.$$" "$cached" || rm -f -- "$cached.partial.$$"
      else
        rm -f -- "$cached.partial.$$"
      fi
    fi
  else
    "$FETCH_PINNED" "$url" "$sha256" "$tarball" >&2
  fi

  [[ "$(sha256sum "$tarball" | cut -d' ' -f1)" == "$sha256" ]] ||
    die "$name tarball SHA-256 mismatch"
  local extract="$work/extract-$name"
  mkdir -p "$extract"
  tar -xzf "$tarball" -C "$extract" "$name"
  [[ -f "$extract/$name" && ! -L "$extract/$name" ]] ||
    die "$name binary missing or symlinked in archive"
  install -m 0755 "$extract/$name" "$dest"
  version_matches "$dest" "$expected" ||
    die "installed $name version does not match '$expected'"
}

install_one syft "$SYFT_VERSION" "$SYFT_URL" "$SYFT_SHA256"
install_one grype "$GRYPE_VERSION" "$GRYPE_URL" "$GRYPE_SHA256"
printf '[install-image-scan-tools] syft %s and grype %s ready at %s\n' \
  "$SYFT_VERSION" "$GRYPE_VERSION" "$dir" >&2
