#!/usr/bin/env bash
# Package one built Windows x86_64 cw.exe into a reproducible release zip,
# SHA256SUMS.windows, and WinGet/Scoop manifests (#6797).
#
# Authenticode signing is cleanly gated behind
# CW_RELEASE_WINDOWS_AUTHENTICODE_ADMITTED (default: false while no Windows
# code-signing certificate is provisioned in OpenBao). When admitted, a signer
# hook (CW_WINDOWS_AUTHENTICODE_SIGNER) is required and must produce a valid
# x86-64 PE executable retaining the embedded cw build record; nothing here
# reads signing credentials or uses the network.
#
# Usage: package-cw-windows.sh <vX.Y.Z> <cw.exe> <dist-dir>
set -euo pipefail

usage() {
  cat <<'EOF'
usage: package-cw-windows.sh <vX.Y.Z> <cw.exe> <dist-dir>

Environment:
  CW_RELEASE_WINDOWS_AUTHENTICODE_ADMITTED  'true' or 'false' (default: false)
  CW_WINDOWS_AUTHENTICODE_SIGNER            executable hook taking <in.exe> <out.exe>
                                            (required when Authenticode is admitted)
EOF
}

die() {
  echo "package-cw-windows: $*" >&2
  exit 1
}

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage
  exit 0
fi

# Packaging runs without release OpenPGP, R2 or mirror credentials.
for name in CW_RELEASE_GPG_PRIVATE_KEY CW_RELEASE_GPG_PASSPHRASE \
  AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY GH_MIRROR_TOKEN_FILE; do
  [ -z "${!name:-}" ] || die "$name must not reach Windows packaging"
done

[ "$#" -eq 3 ] || die "usage: package-cw-windows.sh <vX.Y.Z> <cw.exe> <dist-dir>"
version="$1"
exe_path="$2"
dist_dir="$3"

case "$version" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) die "version must look like vX.Y.Z, got: $version" ;;
esac
[ -f "$exe_path" ] && [ ! -L "$exe_path" ] || die "executable is not a regular file: $exe_path"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pkg_py="$script_dir/cw_windows_package.py"

authenticode="${CW_RELEASE_WINDOWS_AUTHENTICODE_ADMITTED:-false}"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/codewire-cw-windows-pkg.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

staged_exe="$work/cw.exe"
case "$authenticode" in
  false)
    echo "package-cw-windows: Authenticode signing skipped (CW_RELEASE_WINDOWS_AUTHENTICODE_ADMITTED=false); packaging unsigned cw.exe"
    cp "$exe_path" "$staged_exe"
    ;;
  true)
    signer="${CW_WINDOWS_AUTHENTICODE_SIGNER:-}"
    [ -n "$signer" ] && [ -x "$signer" ] ||
      die "CW_RELEASE_WINDOWS_AUTHENTICODE_ADMITTED=true requires executable CW_WINDOWS_AUTHENTICODE_SIGNER"
    echo "package-cw-windows: running Authenticode signer"
    "$signer" "$exe_path" "$staged_exe"
    [ -f "$staged_exe" ] && [ ! -L "$staged_exe" ] ||
      die "Authenticode signer did not produce a regular executable"
    ;;
  *)
    die "CW_RELEASE_WINDOWS_AUTHENTICODE_ADMITTED must be true or false, got: $authenticode"
    ;;
esac

rm -rf "$dist_dir"
mkdir -p "$dist_dir"

python3 -B "$pkg_py" archive --version "$version" --exe "$staged_exe" --dist "$dist_dir"

# Prove archive reproducibility from the exact same executable bytes.
python3 -B "$pkg_py" archive --version "$version" --exe "$staged_exe" --dist "$work/repro" >/dev/null
asset="cw-$version-windows-amd64.zip"
cmp -s "$dist_dir/$asset" "$work/repro/$asset" ||
  die "archive $asset is not reproducible"

(cd "$dist_dir" && sha256sum --check SHA256SUMS.windows)

python3 -B "$pkg_py" manifests \
  --version "$version" \
  --sums "$dist_dir/SHA256SUMS.windows" \
  --output "$dist_dir/manifests"

python3 -B "$pkg_py" verify --version "$version" --dist "$dist_dir"
echo "package-cw-windows: packaged $asset and WinGet/Scoop manifests (authenticode=$authenticode)"
