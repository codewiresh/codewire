#!/usr/bin/env python3
"""Pinned configuration and actual Linux build-family refusal tests; no VM."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("kernel_builder", ROOT / "scripts/ci/verify/build-linux-vmm-kernel.py")
kernel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kernel)


class Configuration(unittest.TestCase):
    def setUp(self):
        self.document = json.loads((kernel.INPUTS / "provenance.json").read_text())
        self.pins = {arch: kernel.architecture_pins(self.document, arch) for arch in kernel.ARCHITECTURES}
        self.configs = {arch: (kernel.INPUTS / shape["config"]).read_bytes()
                        for arch, shape in kernel.ARCHITECTURES.items()}

    def test_actual_config_is_only_the_required_feature_change(self):
        for arch, config in self.configs.items():
            with self.subTest(arch=arch):
                baseline = kernel.configuration(config, self.pins[arch])
                self.assertIn(b"# CONFIG_PROC_CHILDREN is not set\n", baseline)
                self.assertEqual(len(config.split(b"CONFIG_PROC_CHILDREN=y\n")), 2)
                self.assertIn(b"# CONFIG_FS_VERITY is not set\n", baseline)
                self.assertNotIn(b"CONFIG_CRYPTO_HASH_INFO", baseline)
                self.assertEqual(len(config.split(b"CONFIG_FS_VERITY=y\n")), 2)
                self.assertIn(b"# CONFIG_CHECKPOINT_RESTORE is not set\n", baseline)
                self.assertIn(b"# CONFIG_KCMP is not set\n", baseline)
                self.assertIn(b"# CONFIG_UNIX_DIAG is not set\n", baseline)
                self.assertIn(b"# CONFIG_INET_DIAG is not set\n", baseline)
                self.assertIn(b"# CONFIG_NETLINK_DIAG is not set\n", baseline)
                self.assertIn(b"# CONFIG_MSEAL_SYSTEM_MAPPINGS is not set\n", baseline)
                for flag in (
                    b"CONFIG_CHECKPOINT_RESTORE=y\n",
                    b"CONFIG_KCMP=y\n",
                    b"CONFIG_UNIX_DIAG=y\n",
                    b"CONFIG_INET_DIAG=y\n",
                    b"CONFIG_INET_TCP_DIAG=y\n",
                    b"CONFIG_INET_UDP_DIAG=y\n",
                    b"CONFIG_INET_RAW_DIAG=y\n",
                    b"CONFIG_NETLINK_DIAG=y\n",
                ):
                    self.assertEqual(len(config.split(flag)), 2, flag)
                self.assertIn(b"# CONFIG_INET_DIAG_DESTROY is not set\n", config)
                self.assertIn(b"CONFIG_PSI_DEFAULT_DISABLED=y\n", baseline)
                self.assertIn(b"# CONFIG_ZRAM is not set\n", baseline)
                self.assertIn(b"# CONFIG_CRYPTO_LZ4 is not set\n", baseline)
                self.assertIn(b"# CONFIG_CRYPTO_ZSTD is not set\n", baseline)
                for flag in (
                    b"CONFIG_ZRAM=y\n",
                    b"CONFIG_ZSMALLOC=y\n",
                    b"CONFIG_ZRAM_BACKEND_LZ4=y\n",
                    b"CONFIG_ZRAM_BACKEND_ZSTD=y\n",
                    b'CONFIG_ZRAM_DEF_COMP="lz4"\n',
                    b"CONFIG_CRYPTO_LZ4=y\n",
                    b"CONFIG_CRYPTO_ZSTD=y\n",
                    b"# CONFIG_PSI_DEFAULT_DISABLED is not set\n",
                ):
                    self.assertEqual(len(config.split(flag)), 2, flag)
                if arch == "x86_64":
                    self.assertIn(b"# CONFIG_IA32_EMULATION is not set\n", baseline)
                    self.assertIn(b"# CONFIG_COMPAT_32BIT_TIME is not set\n", baseline)
                    self.assertEqual(len(config.split(b"CONFIG_IA32_EMULATION=y\n")), 2)
                    self.assertEqual(len(config.split(b"CONFIG_COMPAT_32BIT_TIME=y\n")), 2)
                    self.assertIn(b"# CONFIG_X86_X32_ABI is not set\n", config)
                    self.assertIn(b"# CONFIG_MEM_SOFT_DIRTY is not set\n", config)
                    self.assertIn(b"# CONFIG_EFI is not set\n", baseline)
                    self.assertIn(b"# CONFIG_MD is not set\n", baseline)
                    self.assertIn(b"# CONFIG_VIRT_DRIVERS is not set\n", baseline)
                    self.assertIn(b"# CONFIG_CRYPTO_XTS is not set\n", baseline)
                    for flag in (
                        b"CONFIG_EFI=y\n",
                        b"CONFIG_EFI_STUB=y\n",
                        b"CONFIG_AMD_MEM_ENCRYPT=y\n",
                        b"CONFIG_SEV_GUEST=y\n",
                        b"CONFIG_BLK_DEV_DM=y\n",
                        b"CONFIG_DM_CRYPT=y\n",
                        b"CONFIG_DM_INTEGRITY=y\n",
                        b"CONFIG_DM_VERITY=y\n",
                        b"CONFIG_CRYPTO_XTS=y\n",
                    ):
                        self.assertEqual(len(config.split(flag)), 2, flag)
                    self.assertIn(b"# CONFIG_INTEL_TDX_GUEST is not set\n", config)
                    self.assertIn(b"# CONFIG_EFI_SECRET is not set\n", config)
                    self.assertIn(b"# CONFIG_VIRTUALIZATION is not set\n", baseline)
                    for flag in (
                        b"CONFIG_VIRTUALIZATION=y\n",
                        b"CONFIG_KVM=y\n",
                        b"CONFIG_KVM_INTEL=y\n",
                        b"CONFIG_KVM_AMD=y\n",
                    ):
                        self.assertEqual(len(config.split(flag)), 2, flag)
                    self.assertIn(b"# CONFIG_KVM_XEN is not set\n", config)
                    self.assertIn(b"# CONFIG_X86_SGX_KVM is not set\n", config)
                else:
                    self.assertIn(b"# CONFIG_COMPAT is not set\n", config)
                    self.assertIn(b"# CONFIG_COMPAT_32BIT_TIME is not set\n", config)

    def test_exact_old_qualified_config_is_refused(self):
        for arch, config in self.configs.items():
            baseline = config.replace(b"CONFIG_PROC_CHILDREN=y\n", b"# CONFIG_PROC_CHILDREN is not set\n")
            with self.subTest(arch=arch), self.assertRaisesRegex(ValueError, "config differs"):
                kernel.configuration(baseline, self.pins[arch])

    def test_the_previous_codewire2_config_without_fs_verity_is_refused(self):
        for arch, config in self.configs.items():
            codewire2 = config.replace(
                b"CONFIG_FS_VERITY=y\n# CONFIG_FS_VERITY_BUILTIN_SIGNATURES is not set\n",
                b"# CONFIG_FS_VERITY is not set\n").replace(b"CONFIG_CRYPTO_HASH_INFO=y\n", b"")
            with self.subTest(arch=arch), self.assertRaisesRegex(ValueError, "config differs"):
                kernel.configuration(codewire2, self.pins[arch])

    def test_the_previous_codewire6_configs_without_zram_are_refused(self):
        for arch, config in self.configs.items():
            without_zram = config.replace(b"CONFIG_ZRAM=y\n", b"# CONFIG_ZRAM is not set\n")
            with self.subTest(arch=arch), self.assertRaisesRegex(ValueError, "config differs"):
                kernel.configuration(without_zram, self.pins[arch])
        x86_without_sev = self.configs["x86_64"].replace(
            b"CONFIG_SEV_GUEST=y\n", b"# CONFIG_SEV_GUEST is not set\n"
        )
        with self.assertRaisesRegex(ValueError, "config differs"):
            kernel.configuration(x86_without_sev, self.pins["x86_64"])

    def test_unadmitted_kernel_surface_and_duplicate_flag_are_refused(self):
        for arch, config in self.configs.items():
            variants = [
                config + b"CONFIG_PROC_CHILDREN=y\n",
                config.replace(b"CONFIG_CHECKPOINT_RESTORE=y\n", b"# CONFIG_CHECKPOINT_RESTORE is not set\n"),
                config.replace(b"CONFIG_KCMP=y\n", b"# CONFIG_KCMP is not set\n"),
                config.replace(b"# CONFIG_INET_DIAG_DESTROY is not set\n", b"CONFIG_INET_DIAG_DESTROY=y\n"),
                config.replace(b"CONFIG_PROC_FS=y\n", b"# CONFIG_PROC_FS is not set\n"),
                config.replace(b"# CONFIG_FS_VERITY_BUILTIN_SIGNATURES is not set\n",
                               b"CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y\n"),
                config.replace(b"CONFIG_CRYPTO_HASH_INFO=y\n", b""),
                config + b"CONFIG_FS_VERITY=y\n",
                config.replace(b"CONFIG_ZRAM=y\n", b"# CONFIG_ZRAM is not set\n"),
                config.replace(b"# CONFIG_PSI_DEFAULT_DISABLED is not set\n", b"CONFIG_PSI_DEFAULT_DISABLED=y\n"),
            ]
            if arch == "x86_64":
                variants.append(config.replace(b"# CONFIG_X86_X32_ABI is not set\n", b"CONFIG_X86_X32_ABI=y\n"))
                variants.append(config.replace(b"# CONFIG_MEM_SOFT_DIRTY is not set\n", b"CONFIG_MEM_SOFT_DIRTY=y\n"))
                variants.append(config.replace(b"# CONFIG_INTEL_TDX_GUEST is not set\n", b"CONFIG_INTEL_TDX_GUEST=y\n"))
                variants.append(config.replace(b"CONFIG_DM_CRYPT=y\n", b"# CONFIG_DM_CRYPT is not set\n"))
                variants.append(config.replace(b"CONFIG_DM_INTEGRITY=y\n", b"# CONFIG_DM_INTEGRITY is not set\n"))
                variants.append(config.replace(b"CONFIG_KVM=y\n", b"# CONFIG_KVM is not set\n"))
                variants.append(config.replace(b"CONFIG_KVM_INTEL=y\n", b"# CONFIG_KVM_INTEL is not set\n"))
                variants.append(config.replace(b"CONFIG_KVM_AMD=y\n", b"# CONFIG_KVM_AMD is not set\n"))
            else:
                variants.append(config.replace(b"# CONFIG_COMPAT is not set\n", b"CONFIG_COMPAT=y\n"))
            for changed in variants:
                with self.subTest(arch=arch, size=len(changed)), self.assertRaises(ValueError):
                    kernel.configuration(changed, self.pins[arch])

    def test_config_is_bound_to_its_own_architecture(self):
        with self.assertRaisesRegex(ValueError, "config differs"):
            kernel.configuration(self.configs["x86_64"], self.pins["arm64"])
        with self.assertRaisesRegex(ValueError, "config differs"):
            kernel.configuration(self.configs["arm64"], self.pins["x86_64"])

    def test_pahole_detection_must_match_the_pinned_tool(self):
        self.assertIn(b"CONFIG_PAHOLE_VERSION=0\n", self.configs["x86_64"])
        self.assertIn(b"CONFIG_PAHOLE_VERSION=131\n", self.configs["arm64"])
        for arch, other in (("x86_64", "v1.31"), ("arm64", None)):
            pins = {**self.pins[arch], "pahole_version": other}
            with self.subTest(arch=arch), self.assertRaisesRegex(ValueError, "pahole detection"):
                kernel.configuration(self.configs[arch], pins)

    def test_x86_64_pins_are_unchanged(self):
        x86 = self.pins["x86_64"]
        self.assertEqual(x86["config_sha256"], "2995b6bae0206e85140426709d1c2df93ce02aa7dcb2e0213c7553d1a0b22c37")
        self.assertEqual(x86["baseline_config_sha256"], "f4c7056b7b1622e3939179521280db1bbc5ce21355685dc9e455fd83add9a4f3")
        self.assertEqual((x86["gcc_version"], x86["ld_version"], x86["pahole_version"]),
                         ("gcc (GCC) 16.1.1 20260728", "GNU ld (GNU Binutils) 2.47", None))
        self.assertEqual(kernel.ARCHITECTURES["x86_64"], {
            "config": "x86_64.config", "make": ("ARCH=x86_64",), "prefix": "", "target": "bzImage",
            "image": "arch/x86/boot/bzImage", "published": "vmlinuz-"})

    def test_arm64_baseline_is_the_qualified_codewire1_config(self):
        arm64 = self.pins["arm64"]
        self.assertEqual(arm64["config_sha256"], "b3a86922621f1bfc7212b86cd4150ab0f2806b6eb86a75303a74d607531a7df5")
        self.assertEqual(arm64["baseline_config_sha256"], "34ac00e19ea5e9973bc36eec4f8a96ef15ec79e1267103c07ecfe687c3e20716")
        self.assertEqual((arm64["gcc_version"], arm64["ld_version"], arm64["pahole_version"]),
                         ("aarch64-linux-gnu-gcc (GCC) 16.1.0", "GNU ld (GNU Binutils) 2.47", "v1.31"))
        self.assertEqual(kernel.ARCHITECTURES["arm64"]["make"], ("ARCH=arm64", "CROSS_COMPILE=aarch64-linux-gnu-"))

    def test_architecture_pins_are_complete_and_unshadowed(self):
        with self.assertRaisesRegex(ValueError, "architecture pins differ"):
            kernel.architecture_pins(self.document, "riscv64")
        extra = {**self.document, "architectures": {**self.document["architectures"], "riscv64": {}}}
        with self.assertRaisesRegex(ValueError, "architecture pins differ"):
            kernel.architecture_pins(extra, "arm64")
        shadow = json.loads(json.dumps(self.document))
        shadow["architectures"]["arm64"]["release"] = "6.18.48-other"
        with self.assertRaisesRegex(ValueError, "shadow"):
            kernel.architecture_pins(shadow, "arm64")

    def test_original_compatibility_patch_and_distinct_release_are_pinned(self):
        for arch, pins in self.pins.items():
            with self.subTest(arch=arch):
                self.assertEqual(kernel.digest(kernel.INPUTS / "dax.patch"), pins["patch_sha256"])
                self.assertEqual(pins["release"], "6.18.48-codewire8")

    def test_image_release_checks(self):
        banner = b"Linux version 6.18.48-codewire8 (codewire@codewire) "
        arm64 = bytearray(0x40); arm64[0x38:0x3c] = b"ARM\x64"
        kernel.check_image(bytes(arm64) + banner, self.pins["arm64"])
        for bad in (bytes(0x40) + banner, bytes(arm64) + banner.replace(b"codewire8", b"codewire7")):
            with self.assertRaisesRegex(ValueError, "arm64 kernel image"):
                kernel.check_image(bad, self.pins["arm64"])
        kernel.check_image(bytes(512) + b"6.18.48-codewire8", self.pins["x86_64"])
        with self.assertRaisesRegex(ValueError, "release"):
            kernel.check_image(bytes(65536) + b"6.18.48-codewire8", self.pins["x86_64"])


class FileCustody(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="kernel-input-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.input = self.root / "input"

    def test_streamed_hash_and_empty_log_bound(self):
        raw = b"kernel-source" * 100000
        self.input.write_bytes(raw)
        self.assertEqual(kernel.digest(self.input, len(raw)), hashlib.sha256(raw).hexdigest())
        self.input.write_bytes(b"")
        self.assertEqual(kernel.digest(self.input, allow_empty=True), hashlib.sha256(b"").hexdigest())
        with self.assertRaises(ValueError):
            kernel.regular(self.input)

    def test_fifo_symlink_hardlink_and_oversize_are_refused(self):
        os.mkfifo(self.input)
        with self.assertRaises(ValueError):
            kernel.regular(self.input)
        self.input.unlink()
        other = self.root / "other"; other.write_bytes(b"abc")
        self.input.symlink_to(other)
        with self.assertRaises(OSError):
            kernel.regular(self.input)
        self.input.unlink()
        os.link(other, self.input)
        with self.assertRaises(ValueError):
            kernel.regular(self.input)
        self.input.unlink()
        self.input.write_bytes(b"abc")
        with self.assertRaises(ValueError):
            kernel.digest(self.input, maximum=2)

    def test_path_replacement_during_held_read_is_refused(self):
        original_read = os.read
        for reader in (kernel.regular, kernel.digest):
            self.input.write_bytes(b"abc")
            replacement = self.root / "replacement"; replacement.write_bytes(b"abc")
            swapped = False
            def read(descriptor, count):
                nonlocal swapped
                result = original_read(descriptor, count)
                if not swapped:
                    replacement.replace(self.input)
                    swapped = True
                return result
            with self.subTest(reader=reader.__name__), mock.patch.object(os, "read", read), \
                    self.assertRaisesRegex(ValueError, "input changed"):
                reader(self.input)

    def test_private_output_rejects_writable_parent_and_existing_leaf(self):
        output = self.root / "build"
        self.root.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "output parent"):
            kernel.admit_output(output)
        self.root.chmod(0o700)
        kernel.admit_output(output)
        kernel.private_directory(output)
        self.assertEqual(output.stat().st_mode & 0o777, 0o700)
        with self.assertRaisesRegex(ValueError, "fresh canonical"):
            kernel.admit_output(output)


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "Linux custody required")
class KernelCustody(unittest.TestCase):
    def setUp(self):
        kernel.arm_custody()
        kernel.STOP = None
        self.tmp = tempfile.TemporaryDirectory(prefix="kernel-custody-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.environment = {"PATH": "/usr/bin:/bin", "HOME": str(self.root), "LC_ALL": "C"}

    def run_command(self, script, timeout=60):
        return kernel.run_owned([sys.executable, "-c", script], self.root, self.environment,
                                self.root / "output.log", time.monotonic() + timeout,
                                grace=0.1, cleanup_bound=60)

    def no_children(self):
        self.assertEqual(kernel.children(), set())
        with self.assertRaises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG | kernel.WALL)

    def test_success_observes_actual_echild(self):
        result = self.run_command("print('kernel-tool-output')")
        self.assertEqual(result["exit"], 0)
        self.assertFalse(result["cleanup_unknown"])
        self.no_children()

    def test_admission_preserves_an_existing_terminal_child(self):
        child = os.fork()
        if child == 0:
            os._exit(37)
        try:
            before = os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
            with self.assertRaisesRegex(ValueError, "existing children"):
                kernel.arm_custody()
            after = os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
            self.assertEqual(before, after)
            self.assertEqual(after.si_status, 37)
        finally:
            os.waitpid(child, 0)
        self.no_children()

    def test_command_failure_is_not_accepted(self):
        with self.assertRaisesRegex(ValueError, "command failed"):
            self.run_command("raise SystemExit(7)")
        self.no_children()

    def test_timeout_joins_sigterm_ignoring_detached_compiler(self):
        script = """import os,signal,time
if os.fork()==0:
 os.setsid(); signal.signal(signal.SIGTERM,signal.SIG_IGN)
 while True: time.sleep(1)
time.sleep(30)
"""
        with self.assertRaisesRegex(ValueError, "command failed"):
            self.run_command(script, timeout=0.2)
        self.no_children()

    def test_deadline_hook_sees_the_live_family_once_before_any_signal(self):
        seen = []

        def hook(session):
            alive = [pid for pid in kernel.children() if os.getsid(pid) == session]
            seen.append((session, alive))

        with self.assertRaisesRegex(ValueError, '"timed_out": true'):
            kernel.run_owned([sys.executable, "-c", "import time; time.sleep(30)"], self.root, self.environment,
                             self.root / "output.log", time.monotonic() + 0.2, grace=0.1, cleanup_bound=60,
                             on_deadline=hook)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][1], [seen[0][0]])
        self.no_children()

    def test_unexpected_surviving_compiler_is_refused_after_cleanup(self):
        script = """import os,signal,time
if os.fork()==0:
 os.setsid(); signal.signal(signal.SIGTERM,signal.SIG_IGN)
 while True: time.sleep(1)
time.sleep(0.1)
"""
        with self.assertRaisesRegex(ValueError, "command failed"):
            self.run_command(script)
        self.no_children()

    def test_cancellation_joins_the_actual_detached_family(self):
        previous = signal.signal(signal.SIGALRM, kernel.on_signal)
        signal.setitimer(signal.ITIMER_REAL, 0.2)
        try:
            with self.assertRaisesRegex(ValueError, '"interrupted": true'):
                self.run_command("""import os,signal,time
if os.fork()==0:
 os.setsid(); signal.signal(signal.SIGTERM,signal.SIG_IGN)
 while True: time.sleep(1)
time.sleep(30)
""")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
            kernel.STOP = None
        self.no_children()

    def test_initial_binding_error_still_joins_the_family(self):
        ready = self.root / "ready"
        original_bind = kernel.bind_child
        first = True
        def bind(pid):
            nonlocal first
            if first:
                first = False
                bound = time.monotonic() + 60
                while not ready.exists() and time.monotonic() < bound:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), "detached fixture did not become ready")
                raise ValueError("injected initial binding error")
            return original_bind(pid)
        with mock.patch.object(kernel, "bind_child", bind), \
                self.assertRaisesRegex(ValueError, "injected initial binding error"):
            self.run_command("""import os,signal,time
if os.fork()==0:
 os.setsid(); signal.signal(signal.SIGTERM,signal.SIG_IGN)
 open('ready','w').close()
 while True: time.sleep(1)
time.sleep(30)
""")
        self.no_children()


if __name__ == "__main__":
    unittest.main()
