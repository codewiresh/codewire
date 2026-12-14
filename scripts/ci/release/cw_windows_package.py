#!/usr/bin/env python3
"""Windows cw release archive and package-manager manifests (#6797).

  admit      admit one freshly built cw.exe: unchanged source, digested
             Cargo dep-info inputs, x86-64 PE header and closed build record
  archive    admit one built cw.exe and write cw-<version>-windows-amd64.zip
             (cw.exe, LICENSE, README.txt; fixed timestamps and order, so the
             same bytes give the same archive) and its SHA256SUMS.windows line
  manifests  write the WinGet (Codewire.cw, schema 1.6.0) and Scoop manifests
             for one archive, by its published digest
  verify     re-derive and verify a packaged Windows release directory
             (reproducible zip, PE build record, SHA256SUMS.windows, manifests,
             and optional OpenPGP signature)

The executable is admitted only as an x86-64 Windows PE whose one embedded cw
build record (crates/codewire-cli-bin/build.rs) names this version and a Windows
target. The archive is served content-addressed like every release object,
at cw/v1/blobs/sha256/<digest>, which is the URL both manifests name and the
digest apps/cli/install.ps1 checks in cw/v1/releases/<version>/SHA256SUMS.windows.
Nothing here signs, publishes or uses the network.
"""

import argparse
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cw_release as release  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
TARGET = "windows-amd64"
WINDOWS_BUILD_TARGETS = ("x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu")
ORIGIN = "https://releases.codewire.sh/"
PACKAGE_IDENTIFIER = "Codewire.cw"
WINGET_SCHEMA = "1.6.0"
PE_MACHINE_AMD64 = 0x8664
# 1980-01-01, the earliest time a zip entry holds: the same input always
# gives the same archive bytes.
ZIP_TIME = (1980, 1, 1, 0, 0, 0)
README = """cw for Windows

  cw login                 sign in to Codewire
  cw create --cloud        create a cloud environment
  cw --help                every command

Local VMs (--local) run Linux cw inside WSL2; cw.exe hands --local commands to
it. Set it up once: `wsl --install`, then inside WSL2:
  curl -fsSL https://codewire.sh/install.sh | sh

https://codewire.sh
"""


class PackageError(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise PackageError(reason)


def asset_name(version):
    return f"cw-{version}-{TARGET}.zip"


def check_pe_amd64(data):
    """Admit only an x86-64 Windows PE executable."""
    require(len(data) >= 0x40 and data[:2] == b"MZ", "cw.exe is not a Windows executable")
    offset, = struct.unpack_from("<I", data, 0x3C)
    require(offset + 6 <= len(data) and data[offset:offset + 4] == b"PE\0\0",
            "cw.exe has no PE header")
    machine, = struct.unpack_from("<H", data, offset + 4)
    require(machine == PE_MACHINE_AMD64, "cw.exe is not an x86-64 executable")


def admit_executable(data, version, target=None, source_revision=None, source_tree=None, rustc=None):
    """The executable's build record must name this version and a Windows target."""
    require(release.release_version(version), "version must be vMAJOR.MINOR.PATCH")
    require(release.MIN_EXECUTABLE <= len(data) <= release.MAX_EXECUTABLE, "cw.exe is out of bounds")
    check_pe_amd64(data)
    try:
        record = release.build_record(data)
    except release.ReleaseError as error:
        raise PackageError(f"cw.exe build record: {error}") from None
    require(record["package_version"] == version,
            f"cw.exe was built as {record['package_version']}, not {version}")
    if target is not None:
        require(target in WINDOWS_BUILD_TARGETS, f"{target} is not a Windows x86-64 target")
        require(record["target"] == target, f"cw.exe was built for {record['target']}, not {target}")
    else:
        require(record["target"] in WINDOWS_BUILD_TARGETS,
                f"cw.exe was built for {record['target']}, not Windows x86-64")
    for field, expected in (("source_revision", source_revision),
                            ("source_tree_sha256", source_tree),
                            ("rustc", rustc)):
        if expected is not None:
            require(record[field] == expected,
                    f"cw.exe compiled {field} {record[field]} differs from the admitted {expected}")
    return record


def admit_build(root, executable, depinfo, target, version, revision, tree_before, rustc, allowed_outside):
    """Admit one freshly built cw.exe: unchanged source, digested inputs and its record."""
    require(release.head_revision(root) == revision and release.source_tree_sha256(root) == tree_before,
            "source changed during the build; no admission is emitted")
    inputs = release.check_build_inputs(root, depinfo, allowed_outside)
    data = release.read_regular(executable, release.MAX_EXECUTABLE)
    record = admit_executable(data, version, target=target, source_revision=revision,
                              source_tree=tree_before, rustc=rustc)
    return data, record, release.sha256(data), inputs


def archive_bytes(executable, license_text):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in (("cw.exe", executable), ("LICENSE", license_text), ("README.txt", README.encode())):
            info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 0
            archive.writestr(info, data, compresslevel=9)
    return buffer.getvalue()


def build_archive(executable_path, version, dist, license_path=ROOT / "LICENSE"):
    """Write the archive and its SHA256SUMS line into dist; return (name, digest)."""
    executable = release.read_regular(executable_path, release.MAX_EXECUTABLE)
    admit_executable(executable, version)
    data = archive_bytes(executable, Path(license_path).read_bytes())
    dist = Path(dist)
    dist.mkdir(parents=True, exist_ok=True)
    name = asset_name(version)
    path = dist / name
    require(not path.exists(), f"{name} already exists in {dist}")
    release.write_new(path, data)
    digest = hashlib.sha256(data).hexdigest()
    with (dist / "SHA256SUMS.windows").open("a") as sums:
        sums.write(f"{digest}  {name}\n")
    return name, digest


def blob_url(digest):
    require(release.is_hex(digest, 64), "digest must be 64 lowercase hex characters")
    return f"{ORIGIN}{release.blob_key(digest)}"


def winget_manifests(version, digest):
    """The three WinGet manifests (version, installer, defaultLocale) as text."""
    package_version = version.removeprefix("v")
    header = (f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.{{kind}}.{WINGET_SCHEMA}.schema.json\n"
              f"PackageIdentifier: {PACKAGE_IDENTIFIER}\nPackageVersion: {package_version}\n")
    version_manifest = (header.format(kind="version")
                        + f"DefaultLocale: en-US\nManifestType: version\nManifestVersion: {WINGET_SCHEMA}\n")
    installer = (header.format(kind="installer")
                 + "InstallerType: zip\nNestedInstallerType: portable\nNestedInstallerFiles:\n"
                 + "- RelativeFilePath: cw.exe\n  PortableCommandAlias: cw\n"
                 + "Installers:\n- Architecture: x64\n"
                 + f"  InstallerUrl: {blob_url(digest)}\n  InstallerSha256: {digest.upper()}\n"
                 + f"ManifestType: installer\nManifestVersion: {WINGET_SCHEMA}\n")
    locale = (header.format(kind="defaultLocale")
              + "PackageLocale: en-US\nPublisher: Codewire\nPublisherUrl: https://codewire.sh\n"
              + "PackageName: cw\nPackageUrl: https://codewire.sh\nLicense: AGPL-3.0-only\n"
              + "ShortDescription: The Codewire CLI for cloud environments, with local VMs through WSL2\n"
              + "Moniker: cw\nTags:\n- codewire\n- cli\n- developer-tools\n"
              + f"ReleaseNotesUrl: https://codewire.sh/releases/{version}\n"
              + f"ManifestType: defaultLocale\nManifestVersion: {WINGET_SCHEMA}\n")
    stem = PACKAGE_IDENTIFIER
    return {f"{stem}.yaml": version_manifest, f"{stem}.installer.yaml": installer,
            f"{stem}.locale.en-US.yaml": locale}


def scoop_manifest(version, digest):
    manifest = {
        "version": version.removeprefix("v"),
        "description": "The Codewire CLI for cloud environments, with local VMs through WSL2",
        "homepage": "https://codewire.sh",
        "license": "AGPL-3.0-only",
        "architecture": {"64bit": {"url": f"{blob_url(digest)}#/{asset_name(version)}", "hash": digest}},
        "bin": "cw.exe",
        "notes": ["Local VMs (--local) run Linux cw inside WSL2; cw.exe hands --local commands to it.",
                  "Set it up once: wsl --install, then inside WSL2: curl -fsSL https://codewire.sh/install.sh | sh"],
    }
    return json.dumps(manifest, indent=2, sort_keys=False) + "\n"


def write_manifests(version, digest, output):
    require(release.release_version(version), "version must be vMAJOR.MINOR.PATCH")
    output = Path(output)
    winget_dir = output / "winget" / "manifests" / "c" / "Codewire" / "cw" / version.removeprefix("v")
    winget_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name, text in winget_manifests(version, digest).items():
        path = winget_dir / name
        path.write_text(text)
        written.append(path)
    scoop = output / "scoop" / "cw.json"
    scoop.parent.mkdir(parents=True, exist_ok=True)
    scoop.write_text(scoop_manifest(version, digest))
    written.append(scoop)
    return written


def digest_from_sums(sums_path, version):
    name = asset_name(version)
    digests = [line.split()[0] for line in Path(sums_path).read_text().splitlines()
               if len(line.split()) == 2 and line.split()[1] == name]
    require(len(digests) == 1 and release.is_hex(digests[0], 64), f"SHA256SUMS does not list exactly one {name}")
    return digests[0]


def verify_dist(dist, version, trust=None, source_revision=None, source_tree=None):
    """Re-derive and verify a packaged Windows release directory."""
    require(release.release_version(version), "version must be vMAJOR.MINOR.PATCH")
    dist = Path(dist)
    name = asset_name(version)
    sums_bytes = release.read_regular(dist / "SHA256SUMS.windows", release.MAX_JSON)
    zip_bytes = release.read_regular(dist / name, release.MAX_EXECUTABLE)
    digest = release.sha256(zip_bytes)
    require(sums_bytes == f"{digest}  {name}\n".encode(),
            f"SHA256SUMS.windows does not match {name}")
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as archive:
            require(archive.namelist() == ["cw.exe", "LICENSE", "README.txt"],
                    "Windows archive entries are not exactly cw.exe, LICENSE, README.txt")
            executable = archive.read("cw.exe")
            license_bytes = archive.read("LICENSE")
            readme_bytes = archive.read("README.txt")
    except zipfile.BadZipFile:
        raise PackageError(f"{name} is not a valid zip archive") from None
    record = admit_executable(executable, version, source_revision=source_revision, source_tree=source_tree)
    require(readme_bytes == README.encode(), "README.txt in Windows archive differs from expected text")
    require(archive_bytes(executable, license_bytes) == zip_bytes,
            f"{name} is not in canonical reproducible zip form")
    manifests_dir = dist / "manifests"
    has_manifests = manifests_dir.exists()
    if has_manifests:
        winget_dir = manifests_dir / "winget" / "manifests" / "c" / "Codewire" / "cw" / version.removeprefix("v")
        for filename, expected_text in winget_manifests(version, digest).items():
            actual = release.read_regular(winget_dir / filename, release.MAX_JSON).decode()
            require(actual == expected_text, f"WinGet manifest {filename} differs from {name}")
        actual_scoop = release.read_regular(manifests_dir / "scoop" / "cw.json", release.MAX_JSON).decode()
        require(actual_scoop == scoop_manifest(version, digest), f"Scoop manifest differs from {name}")
    if trust is not None:
        sums_sig = release.read_regular(dist / "SHA256SUMS.windows.asc", release.MAX_SIGNATURE)
        release.verify_detached(sums_bytes, sums_sig, trust)
    return {"version": version, "asset": name, "sha256": digest, "record": record,
            "manifests": has_manifests, "signed": trust is not None}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    admit = commands.add_parser("admit")
    admit.add_argument("--source-root", required=True, type=Path)
    admit.add_argument("--executable", required=True, type=Path)
    admit.add_argument("--depinfo", required=True, type=Path)
    admit.add_argument("--target", required=True)
    admit.add_argument("--version", required=True)
    admit.add_argument("--source-sha", required=True)
    admit.add_argument("--source-digest-before", required=True)
    admit.add_argument("--target-dir", required=True, type=Path)
    admit.add_argument("--cargo-home", required=True, type=Path)
    archive = commands.add_parser("archive")
    archive.add_argument("--version", required=True)
    archive.add_argument("--exe", required=True, type=Path)
    archive.add_argument("--dist", required=True, type=Path)
    manifests = commands.add_parser("manifests")
    manifests.add_argument("--version", required=True)
    source = manifests.add_mutually_exclusive_group(required=True)
    source.add_argument("--sha256")
    source.add_argument("--sums", type=Path)
    manifests.add_argument("--output", required=True, type=Path)
    verify = commands.add_parser("verify")
    verify.add_argument("--version", required=True)
    verify.add_argument("--dist", required=True, type=Path)
    verify.add_argument("--signed", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "admit":
            rustc = release.toolchain_rustc(args.source_root, subprocess.check_output(
                ["rustc", "--version"], cwd=args.source_root, text=True))
            _, record, digest, inputs = admit_build(
                args.source_root, args.executable, args.depinfo, args.target, args.version,
                args.source_sha, args.source_digest_before, rustc,
                (args.target_dir, args.cargo_home / "registry", args.cargo_home / "git"))
            print(f"cw-windows: admitted target={record['target']} version={record['package_version']} "
                  f"inputs={inputs} sha256={digest}")
        elif args.command == "archive":
            name, digest = build_archive(args.exe, args.version, args.dist)
            print(f"cw-windows: archive {name} sha256={digest}")
        elif args.command == "manifests":
            digest = args.sha256 or digest_from_sums(args.sums, args.version)
            for path in write_manifests(args.version, digest, args.output):
                print(f"cw-windows: wrote {os.path.relpath(path, args.output)}")
        else:
            result = verify_dist(args.dist, args.version, release.PRODUCTION_TRUST if args.signed else None)
            print(f"cw-windows: verified asset={result['asset']} version={result['version']} "
                  f"sha256={result['sha256']} manifests={str(result['manifests']).lower()} "
                  f"signed={str(result['signed']).lower()}")
    except (PackageError, release.ReleaseError, subprocess.CalledProcessError, OSError) as error:
        print(f"cw-windows: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
