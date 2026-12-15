#!/usr/bin/env bash
# Build the Inspect AI provider (inspect-codewire on PyPI) as one sdist and one wheel.
#
# usage: package-inspect-codewire.sh OUTDIR
#
# The build runs with hash-pinned build tools (shared with the Python SDK),
# verifies the expected wheel and sdist filenames and package contents, and
# refuses any archive that leaks test files or omits the Inspect AI entry point.
set -euo pipefail

[[ $# -eq 1 ]] || {
  printf 'usage: package-inspect-codewire.sh OUTDIR\n' >&2
  exit 2
}
root="$(cd "$(dirname "$0")/../../.." && pwd)"
mkdir -p "$1"
outdir="$(cd "$1" && pwd)"

work="$(mktemp -d "${TMPDIR:-/tmp}/codewire-inspect-codewire-build.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

python3 -m venv "$work/venv"
"$work/venv/bin/python" -m pip install --quiet --require-hashes \
  -r "$root/libs/sdk-python/requirements-pip.lock"
"$work/venv/bin/python" -m pip install --quiet --require-hashes \
  -r "$root/libs/sdk-python/requirements-build.lock"
"$work/venv/bin/python" -m build --no-isolation --outdir "$work/dist" "$root/integrations/inspect"

python3 -I -B - "$root/integrations/inspect/pyproject.toml" "$work/dist" <<'PY'
import pathlib
import sys
import tarfile
import tomllib
import zipfile

pyproject_path = pathlib.Path(sys.argv[1])
dist_dir = pathlib.Path(sys.argv[2])

with pyproject_path.open("rb") as handle:
    pyproject = tomllib.load(handle)

version = pyproject.get("project", {}).get("version")
if not isinstance(version, str) or not version:
    raise SystemExit("inspect-codewire pyproject.toml is missing project.version")

expected_sdist = f"inspect_codewire-{version}.tar.gz"
expected_wheel = f"inspect_codewire-{version}-py3-none-any.whl"
actual_files = sorted(p.name for p in dist_dir.iterdir() if p.is_file())
if actual_files != sorted([expected_sdist, expected_wheel]):
    raise SystemExit(
        f"expected only {expected_sdist} and {expected_wheel}, found: {actual_files}"
    )

sdist_path = dist_dir / expected_sdist
wheel_path = dist_dir / expected_wheel

required_module_files = (
    "inspect_codewire/__init__.py",
    "inspect_codewire/_compat.py",
    "inspect_codewire/_registry.py",
    "inspect_codewire/config.py",
    "inspect_codewire/py.typed",
    "inspect_codewire/sandbox.py",
)

with tarfile.open(sdist_path, "r:gz") as archive:
    sdist_names = [name.split("/", 1)[-1] for name in archive.getnames()]
for rel in (*required_module_files, "LICENSE", "README.md", "pyproject.toml"):
    if rel not in sdist_names:
        raise SystemExit(f"inspect-codewire sdist is missing {rel}")
if any(name == "tests" or name.startswith("tests/") for name in sdist_names):
    raise SystemExit("inspect-codewire sdist leaked tests/")

with zipfile.ZipFile(wheel_path) as archive:
    wheel_names = archive.namelist()
    for rel in required_module_files:
        if rel not in wheel_names:
            raise SystemExit(f"inspect-codewire wheel is missing {rel}")
    if any(name.startswith("tests/") for name in wheel_names):
        raise SystemExit("inspect-codewire wheel leaked tests/")
    entry_points_name = f"inspect_codewire-{version}.dist-info/entry_points.txt"
    if entry_points_name not in wheel_names:
        raise SystemExit(f"inspect-codewire wheel is missing {entry_points_name}")
    entry_points = archive.read(entry_points_name).decode("utf-8")
    if "codewire = inspect_codewire._registry" not in entry_points:
        raise SystemExit("inspect-codewire wheel entry_points.txt is missing the inspect_ai codewire provider")
PY

sdist="$(find "$work/dist" -maxdepth 1 -type f -name '*.tar.gz' -print -quit)"
wheel="$(find "$work/dist" -maxdepth 1 -type f -name '*.whl' -print -quit)"
cp "$sdist" "$wheel" "$outdir/"
printf '[package-inspect-codewire] wrote %s and %s\n' "$outdir/${sdist##*/}" "$outdir/${wheel##*/}"
