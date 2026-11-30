#!/usr/bin/env python3
"""The Windows cw release archive, its manifests, and the PowerShell installer.

The archive and manifest tests run the real cw_windows_package.py against a
synthetic PE executable that carries the build record build.rs embeds; nothing
is compiled, signed or published. The installer runs under PowerShell (`pwsh`)
when one is installed, against fixture release objects through a stand-in for
its one download function; without PowerShell those cases are skipped and the
installer's fixed contract is still checked from its text.
"""

import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts/ci/release"))
import cw_windows_package as pkg  # noqa: E402

SCRIPT = ROOT / "scripts/ci/release/cw_windows_package.py"
PACKAGE_SCRIPT = ROOT / "scripts/ci/release/package-cw-windows.sh"
INSTALLER = ROOT / "apps/cli/install.ps1"
VERSION = "v1.2.3"
RUSTC = "rustc 1.93.0 (synthetic 2026-01-01)"


def build_record(version, target, source_revision=None, source_tree=None, rustc=RUSTC):
    body = json.dumps({"package_version": version, "rustc": rustc, "source_revision": source_revision,
                       "source_tree_sha256": source_tree, "target": target},
                      sort_keys=True, separators=(",", ":")).encode() + b"\n"
    return pkg.release.BUILD_RECORD_MAGIC + struct.pack("<I", len(body)) + body


def pe_executable(version=VERSION, target="x86_64-pc-windows-msvc", machine=0x8664, record=True,
                  source_revision=None, source_tree=None, rustc=RUSTC):
    data = bytearray(0x200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, machine)
    if record:
        data += build_record(version, target, source_revision=source_revision, source_tree=source_tree, rustc=rustc)
    data += b"\x5a" * 64
    return bytes(data)


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="cw-windows-package."))

    def tearDown(self):
        shutil.rmtree(self.base)

    def write_exe(self, data, name="cw.exe"):
        path = self.base / name
        path.write_bytes(data)
        return path

    def run_script(self, *args):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), *args], capture_output=True, text=True)

    def test_the_archive_holds_cw_exe_license_and_readme_and_is_reproducible(self):
        exe = self.write_exe(pe_executable())
        first = self.run_script("archive", "--version", VERSION, "--exe", str(exe), "--dist", str(self.base / "a"))
        second = self.run_script("archive", "--version", VERSION, "--exe", str(exe), "--dist", str(self.base / "b"))
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        name = f"cw-{VERSION}-windows-amd64.zip"
        data = (self.base / "a" / name).read_bytes()
        self.assertEqual(data, (self.base / "b" / name).read_bytes(), "same input, same archive")
        digest = hashlib.sha256(data).hexdigest()
        self.assertIn(f"archive {name} sha256={digest}", first.stdout)
        self.assertEqual((self.base / "a/SHA256SUMS.windows").read_text(), f"{digest}  {name}\n")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.namelist(), ["cw.exe", "LICENSE", "README.txt"])
            self.assertEqual(archive.read("cw.exe"), exe.read_bytes())
            self.assertIn(b"AFFERO", archive.read("LICENSE"))
            self.assertIn(b"wsl --install", archive.read("README.txt"))

    def test_only_a_windows_x64_cw_of_this_version_is_admitted(self):
        cases = {
            "elf": (b"\x7fELF" + b"\0" * 600, "not a Windows executable"),
            "arm64": (pe_executable(machine=0xAA64), "not an x86-64 executable"),
            "no-record": (pe_executable(record=False), "build record"),
            "other-version": (pe_executable(version="v9.9.9"), "built as v9.9.9"),
            "linux-target": (pe_executable(target="x86_64-unknown-linux-musl"), "not Windows x86-64"),
        }
        for label, (data, reason) in cases.items():
            with self.subTest(case=label):
                exe = self.write_exe(data, f"{label}.exe")
                result = self.run_script("archive", "--version", VERSION, "--exe", str(exe),
                                         "--dist", str(self.base / label))
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)
                self.assertFalse((self.base / label / f"cw-{VERSION}-windows-amd64.zip").exists())
        gnu = self.write_exe(pe_executable(target="x86_64-pc-windows-gnu"), "gnu.exe")
        self.assertEqual(self.run_script("archive", "--version", VERSION, "--exe", str(gnu),
                                         "--dist", str(self.base / "gnu")).returncode, 0)

    def test_manifests_name_the_content_addressed_archive_and_its_digest(self):
        digest = "ab" * 32
        sums = self.base / "SHA256SUMS"
        sums.write_text(f"{'cd' * 32}  cw-{VERSION}-aarch64-apple-darwin\n{digest}  cw-{VERSION}-windows-amd64.zip\n")
        result = self.run_script("manifests", "--version", VERSION, "--sums", str(sums),
                                 "--output", str(self.base / "out"))
        self.assertEqual(result.returncode, 0, result.stderr)
        url = f"https://releases.codewire.sh/cw/v1/blobs/sha256/{digest}"
        winget = self.base / "out/winget/manifests/c/Codewire/cw/1.2.3"
        installer = (winget / "Codewire.cw.installer.yaml").read_text()
        for line in ("PackageIdentifier: Codewire.cw", "PackageVersion: 1.2.3", "InstallerType: zip",
                     "NestedInstallerType: portable", "- RelativeFilePath: cw.exe", "  PortableCommandAlias: cw",
                     "- Architecture: x64", f"  InstallerUrl: {url}", f"  InstallerSha256: {digest.upper()}",
                     "ManifestType: installer", "ManifestVersion: 1.6.0"):
            self.assertIn(line + "\n", installer)
        self.assertIn("ManifestType: version\n", (winget / "Codewire.cw.yaml").read_text())
        locale = (winget / "Codewire.cw.locale.en-US.yaml").read_text()
        self.assertIn("License: AGPL-3.0-only\n", locale)
        self.assertIn("ManifestType: defaultLocale\n", locale)
        scoop = json.loads((self.base / "out/scoop/cw.json").read_text())
        self.assertEqual(scoop["version"], "1.2.3")
        self.assertEqual(scoop["bin"], "cw.exe")
        self.assertEqual(scoop["architecture"]["64bit"],
                         {"url": f"{url}#/cw-{VERSION}-windows-amd64.zip", "hash": digest})

    def test_manifests_refuse_a_missing_ambiguous_or_malformed_digest(self):
        sums = self.base / "SHA256SUMS"
        for label, text in (("missing", f"{'ab' * 32}  cw-{VERSION}-x86_64-unknown-linux-musl\n"),
                            ("twice", f"{'ab' * 32}  cw-{VERSION}-windows-amd64.zip\n" * 2),
                            ("short", f"abc  cw-{VERSION}-windows-amd64.zip\n")):
            with self.subTest(case=label):
                sums.write_text(text)
                result = self.run_script("manifests", "--version", VERSION, "--sums", str(sums),
                                         "--output", str(self.base / label))
                self.assertEqual(result.returncode, 1)
                self.assertIn("does not list exactly one", result.stderr)
        result = self.run_script("manifests", "--version", "1.2.3", "--sha256", "ab" * 32,
                                 "--output", str(self.base / "bad-version"))
        self.assertEqual(result.returncode, 1)

    def test_verify_admits_canonical_package_and_rejects_tampering(self):
        exe = self.write_exe(pe_executable(target="x86_64-pc-windows-gnu"))
        dist = self.base / "dist"
        self.assertEqual(self.run_script("archive", "--version", VERSION, "--exe", str(exe),
                                         "--dist", str(dist)).returncode, 0)
        self.assertEqual(self.run_script("manifests", "--version", VERSION,
                                         "--sums", str(dist / "SHA256SUMS.windows"),
                                         "--output", str(dist / "manifests")).returncode, 0)
        ok = self.run_script("verify", "--version", VERSION, "--dist", str(dist))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn(f"verified asset=cw-{VERSION}-windows-amd64.zip version={VERSION}", ok.stdout)
        self.assertIn("manifests=true signed=false", ok.stdout)
        # Tampering a manifest fails verification.
        scoop = dist / "manifests/scoop/cw.json"
        original_scoop = scoop.read_text()
        scoop.write_text(original_scoop.replace("cw.exe", "evil.exe"))
        bad_manifest = self.run_script("verify", "--version", VERSION, "--dist", str(dist))
        self.assertEqual(bad_manifest.returncode, 1)
        self.assertIn("Scoop manifest differs", bad_manifest.stderr)
        scoop.write_text(original_scoop)
        # Tampering the zip without updating SHA256SUMS.windows fails verification.
        zip_path = dist / f"cw-{VERSION}-windows-amd64.zip"
        zip_path.write_bytes(zip_path.read_bytes() + b"x")
        bad_zip = self.run_script("verify", "--version", VERSION, "--dist", str(dist))
        self.assertEqual(bad_zip.returncode, 1)

    def test_package_script_gates_authenticode_and_refuses_release_secrets(self):
        exe = self.write_exe(pe_executable(target="x86_64-pc-windows-gnu"))
        dist = self.base / "pkg-unsigned"
        env = {"PATH": os.environ["PATH"], "HOME": str(self.base), "RUNNER_TEMP": str(self.base)}
        unsigned = subprocess.run(["bash", str(PACKAGE_SCRIPT), VERSION, str(exe), str(dist)],
                                  env=env, capture_output=True, text=True)
        self.assertEqual(unsigned.returncode, 0, unsigned.stderr + unsigned.stdout)
        self.assertIn("Authenticode signing skipped", unsigned.stdout)
        self.assertTrue((dist / f"cw-{VERSION}-windows-amd64.zip").is_file())
        self.assertTrue((dist / "SHA256SUMS.windows").is_file())
        self.assertTrue((dist / "manifests/scoop/cw.json").is_file())
        # Admitted Authenticode without a signer fails closed.
        missing_signer = subprocess.run(
            ["bash", str(PACKAGE_SCRIPT), VERSION, str(exe), str(self.base / "pkg-nosigner")],
            env={**env, "CW_RELEASE_WINDOWS_AUTHENTICODE_ADMITTED": "true"},
            capture_output=True, text=True,
        )
        self.assertEqual(missing_signer.returncode, 1)
        self.assertIn("CW_WINDOWS_AUTHENTICODE_SIGNER", missing_signer.stderr)
        # Admitted Authenticode with a fake signer packages the signed bytes.
        signer = self.base / "fake-authenticode.sh"
        signer.write_text("#!/usr/bin/env bash\nset -euo pipefail\ncp \"$1\" \"$2\"\nprintf 'SIG' >> \"$2\"\n")
        signer.chmod(0o755)
        dist_signed = self.base / "pkg-signed"
        signed = subprocess.run(
            ["bash", str(PACKAGE_SCRIPT), VERSION, str(exe), str(dist_signed)],
            env={**env, "CW_RELEASE_WINDOWS_AUTHENTICODE_ADMITTED": "true",
                 "CW_WINDOWS_AUTHENTICODE_SIGNER": str(signer)},
            capture_output=True, text=True,
        )
        self.assertEqual(signed.returncode, 0, signed.stderr + signed.stdout)
        self.assertIn("authenticode=true", signed.stdout)
        self.assertNotEqual((dist / f"cw-{VERSION}-windows-amd64.zip").read_bytes(),
                            (dist_signed / f"cw-{VERSION}-windows-amd64.zip").read_bytes())
        # Malformed gate value or release secret fails closed.
        bad_gate = subprocess.run(
            ["bash", str(PACKAGE_SCRIPT), VERSION, str(exe), str(self.base / "pkg-badgate")],
            env={**env, "CW_RELEASE_WINDOWS_AUTHENTICODE_ADMITTED": "maybe"},
            capture_output=True, text=True,
        )
        self.assertEqual(bad_gate.returncode, 1)
        with_secret = subprocess.run(
            ["bash", str(PACKAGE_SCRIPT), VERSION, str(exe), str(self.base / "pkg-secret")],
            env={**env, "CW_RELEASE_GPG_PRIVATE_KEY": "synthetic"},
            capture_output=True, text=True,
        )
        self.assertEqual(with_secret.returncode, 1)
        self.assertIn("must not reach Windows packaging", with_secret.stderr)


class InstallerContractTest(unittest.TestCase):
    """What install.ps1 must keep, read from its text."""

    text = INSTALLER.read_text()

    def test_it_downloads_only_from_the_release_origin_without_redirects(self):
        self.assertIn("$script:CwOrigin = 'https://releases.codewire.sh/'", self.text)
        self.assertIn("-MaximumRedirection 0", self.text)
        self.assertIn("'Accept-Encoding' = 'identity'", self.text)
        self.assertIn("[Net.SecurityProtocolType]::Tls12", self.text)
        self.assertIn("cw/v1/channels/stable.json", self.text)
        self.assertIn('cw/v1/releases/$Version/SHA256SUMS.windows', self.text)
        self.assertIn('cw/v1/blobs/sha256/$digest', self.text)

    def test_it_installs_the_asset_the_packager_writes_after_checking_its_digest(self):
        self.assertIn('return "cw-$Tag-$Target.zip"', self.text)
        self.assertIn("'windows-amd64'", self.text)
        self.assertEqual(pkg.asset_name(VERSION), f"cw-{VERSION}-windows-amd64.zip")
        self.assertIn("Get-FileHash -LiteralPath $Path -Algorithm SHA256", self.text)
        self.assertIn("if ($actual -cne $digest)", self.text)
        self.assertLess(self.text.index("if ($actual -cne $digest)"), self.text.index("Expand-CwArchive $archive"))

    def test_a_truncated_download_runs_nothing(self):
        lines = [line for line in self.text.splitlines() if line.strip()]
        self.assertEqual(lines[-1], "}")
        self.assertEqual(lines[-3], "if ($env:CW_INSTALL_NO_RUN -ne '1') {")
        self.assertEqual(lines[-2].strip(),
                         "Invoke-CwInstaller -Version $Version -InstallDir $InstallDir -NoModifyPath:$NoModifyPath")
        # Under `irm | iex` a refusal must never `exit` the user's shell.
        self.assertIn("if ($script:CwRunAsFile) { exit 1 }", self.text)


def powershell():
    return shutil.which("pwsh")


@unittest.skipUnless(powershell(), "PowerShell (pwsh) is not installed")
class InstallerRunTest(unittest.TestCase):
    """install.ps1 under PowerShell, with fixture release objects."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="cw-install-ps1."))
        self.objects = self.base / "objects"
        self.exe = pe_executable()
        archive = pkg.archive_bytes(self.exe, b"LICENSE")
        self.digest = hashlib.sha256(archive).hexdigest()
        self.write(f"cw/v1/blobs/sha256/{self.digest}", archive)
        self.write(f"cw/v1/releases/{VERSION}/SHA256SUMS.windows",
                   f"{self.digest}  cw-{VERSION}-windows-amd64.zip\n".encode())
        self.write("cw/v1/channels/stable.json",
                   json.dumps({"pointer": {"release_tag": VERSION}}).encode())

    def tearDown(self):
        shutil.rmtree(self.base)

    def write(self, key, data):
        path = self.objects / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def install(self, *args, env=None):
        fixture = f"""
$ErrorActionPreference = 'Stop'
$env:CW_INSTALL_NO_RUN = '1'
. '{INSTALLER}'
$env:PROCESSOR_ARCHITECTURE = 'AMD64'
function Invoke-CwFetch([string]$Key, [string]$OutFile, [long]$Cap, [int]$TimeoutSec) {{
    Add-Content -LiteralPath '{self.base / "fetched.log"}' -Value $Key
    $source = Join-Path '{self.objects}' $Key
    if (-not (Test-Path -LiteralPath $source)) {{ Stop-CwInstall "https://releases.codewire.sh/$Key answered HTTP 404" }}
    Copy-Item -LiteralPath $source -Destination $OutFile
}}
function Add-CwUserPath([string]$Directory) {{ return $false }}
Invoke-CwInstaller {' '.join(args)}
"""
        return subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", fixture],
                              capture_output=True, text=True, env={**os.environ, **(env or {})})

    def test_the_stable_release_installs_cw_exe(self):
        result = self.install(f"-InstallDir '{self.base / 'bin'}'", "-NoModifyPath")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual((self.base / "bin/cw.exe").read_bytes(), self.exe)
        self.assertIn(f"Installed cw {VERSION}", result.stdout)
        self.assertEqual((self.base / "fetched.log").read_text().split(),
                         ["cw/v1/channels/stable.json", f"cw/v1/releases/{VERSION}/SHA256SUMS.windows",
                          f"cw/v1/blobs/sha256/{self.digest}"])

    def test_a_tampered_archive_is_refused_and_nothing_is_installed(self):
        self.write(f"cw/v1/blobs/sha256/{self.digest}", b"PK tampered")
        result = self.install(f"-Version {VERSION}", f"-InstallDir '{self.base / 'bin'}'", "-NoModifyPath")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr,
                         f"cw install: REJECT the downloaded archive does not match SHA256SUMS for "
                         f"cw-{VERSION}-windows-amd64.zip\n")
        self.assertFalse((self.base / "bin/cw.exe").exists())

    def test_a_bad_version_or_unlisted_asset_is_refused(self):
        bad = self.install("-Version 'latest'", f"-InstallDir '{self.base / 'bin'}'", "-NoModifyPath")
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(bad.stderr, "cw install: REJECT version must be an exact release tag such as v1.2.3\n")
        self.write(f"cw/v1/releases/{VERSION}/SHA256SUMS.windows", b"")
        unlisted = self.install(f"-Version {VERSION}", f"-InstallDir '{self.base / 'bin'}'", "-NoModifyPath")
        self.assertEqual(unlisted.returncode, 1)
        self.assertEqual(unlisted.stderr,
                         f"cw install: REJECT SHA256SUMS does not list exactly one cw-{VERSION}-windows-amd64.zip\n")
        self.assertFalse((self.base / "bin/cw.exe").exists())


if __name__ == "__main__":
    unittest.main()
