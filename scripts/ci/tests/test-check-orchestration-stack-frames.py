#!/usr/bin/env python3
"""Unit tests for scripts/ci/verify/check-orchestration-stack-frames.py."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/ci/verify/check-orchestration-stack-frames.py"


def load_module():
    spec = importlib.util.spec_from_file_location("check_orchestration_stack_frames", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MOD = load_module()


class ParseDisassemblyTests(unittest.TestCase):
    def test_parses_loop_probe_with_remainder(self) -> None:
        disasm = """
000000000448e1e0 <fork_env_poll>:
 448e1e0:\tpush   %rbp
 448e1e1:\tpush   %r15
 448e1ea:\tmov    %rsp,%r11
 448e1ed:\tsub    $0x14000,%r11
 448e1f4:\tsub    $0x1000,%rsp
 448e1fb:\tmovq   $0x0,(%rsp)
 448e203:\tcmp    %r11,%rsp
 448e206:\tjne    448e1f4 <fork_env_poll+0x14>
 448e208:\tsub    $0x268,%rsp
 448e20f:\tmov    %rdi,%r15
""".splitlines()
        result = MOD.parse_disassembly(disasm)
        self.assertEqual(result.functions_scanned, 1)
        rec = result.frames["fork_env_poll"]
        self.assertEqual(rec.size_bytes, 0x14000 + 0x268)
        self.assertEqual(rec.kind, "loop_probe")

    def test_parses_unrolled_inline_probe(self) -> None:
        disasm = """
0000000004477f90 <unrolled_future_poll>:
 4477f90:\tpush   %rbp
 4477f9a:\tsub    $0x1000,%rsp
 4477fa1:\tmovq   $0x0,(%rsp)
 4477fa9:\tsub    $0x1000,%rsp
 4477fb0:\tmovq   $0x0,(%rsp)
 4477fb8:\tsub    $0x1000,%rsp
 4477fbf:\tmovq   $0x0,(%rsp)
 4477fc7:\tsub    $0x7e8,%rsp
 4477fce:\tmov    %rdx,%r15
""".splitlines()
        result = MOD.parse_disassembly(disasm)
        rec = result.frames["unrolled_future_poll"]
        self.assertEqual(rec.size_bytes, 0x3000 + 0x7E8)
        self.assertEqual(rec.kind, "prologue_sum")

    def test_parses_lea_probe_and_probestack_and_direct_sub(self) -> None:
        disasm = """
0000000001000000 <lea_probe_fn>:
 1000000:\tpush   %rbx
 1000001:\tlea    -0x20000(%rsp),%r11
 1000009:\tsub    $0x1000,%rsp
 1000010:\torq    $0x0,(%rsp)
 1000015:\tcmp    %r11,%rsp
 1000018:\tjne    1000009 <lea_probe_fn+0x9>
 100001a:\tsub    $0x100,%rsp
 1000021:\tret

0000000002000000 <probestack_fn>:
 2000000:\tpush   %rbp
 2000001:\tmov    $0x30000,%eax
 2000006:\tcall   100 <__rust_probestack>
 200000b:\tsub    %rax,%rsp
 200000e:\tret

0000000003000000 <direct_sub_fn>:
 3000000:\tsub    $0x1a5e0,%rsp
 3000007:\tret
""".splitlines()
        result = MOD.parse_disassembly(disasm)
        self.assertEqual(result.functions_scanned, 3)
        self.assertEqual(result.frames["lea_probe_fn"].size_bytes, 0x20100)
        self.assertEqual(result.frames["probestack_fn"].size_bytes, 0x30000)
        self.assertEqual(result.frames["direct_sub_fn"].size_bytes, 0x1A5E0)

    def test_ignores_sign_extended_negative_sub_rsp(self) -> None:
        disasm = """
0000000004000000 <fiat_p256_square>:
 4000000:\tsub    $0x80,%rsp
 4000007:\tmov    %rdi,%rax
 400000a:\tsub    $0xffffffffffffff80,%rsp
 4000011:\tret
""".splitlines()
        result = MOD.parse_disassembly(disasm)
        self.assertEqual(result.frames["fiat_p256_square"].size_bytes, 0x80)


class CliGateTests(unittest.TestCase):
    def _tmpdir(self) -> tempfile.TemporaryDirectory[str]:
        # Workstations may mount /tmp noexec; place temp fixtures with stub
        # executables under an exec-capable directory when TMPDIR is unset.
        base = os.environ.get("TMPDIR")
        if base:
            Path(base).mkdir(parents=True, exist_ok=True)
            return tempfile.TemporaryDirectory(dir=base)
        fallback = ROOT / ".tmp"
        fallback.mkdir(parents=True, exist_ok=True)
        return tempfile.TemporaryDirectory(dir=str(fallback))

    def _run_cli(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_passes_under_ceiling_and_emits_json(self) -> None:
        with self._tmpdir() as tmp:
            disasm = Path(tmp) / "ok.s"
            disasm.write_text(
                "0000000000001000 <small_fn>:\n"
                " 1000:\tsub    $0x10000,%rsp\n"
                " 1007:\tret\n",
                encoding="utf-8",
            )
            proc = self._run_cli(
                "--disassembly-file",
                str(disasm),
                "--max-frame-bytes",
                "131072",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["max_frame_bytes"], 65536)
            self.assertEqual(payload["offenders"], [])

    def test_fails_closed_when_frame_exceeds_ceiling(self) -> None:
        with self._tmpdir() as tmp:
            disasm = Path(tmp) / "huge.s"
            disasm.write_text(
                "0000000000001000 <huge_unboxed_future>:\n"
                " 1000:\tmov    %rsp,%r11\n"
                " 1003:\tsub    $0x110000,%r11\n"
                " 100a:\tsub    $0x1000,%rsp\n"
                " 1011:\tmovq   $0x0,(%rsp)\n"
                " 1019:\tcmp    %r11,%rsp\n"
                " 101c:\tjne    100a <huge_unboxed_future+0xa>\n"
                " 101e:\tsub    $0x200,%rsp\n"
                " 1025:\tret\n",
                encoding="utf-8",
            )
            proc = self._run_cli(
                "--disassembly-file",
                str(disasm),
                "--max-frame-bytes",
                "524288",
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("::error::1 function(s) exceed", proc.stderr)
            self.assertIn("huge_unboxed_future", proc.stderr)

    def test_fails_closed_on_empty_disassembly(self) -> None:
        with self._tmpdir() as tmp:
            disasm = Path(tmp) / "empty.s"
            disasm.write_text("", encoding="utf-8")
            proc = self._run_cli("--disassembly-file", str(disasm))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("parsed no stack frames", proc.stderr)

    def test_fails_closed_on_missing_binary(self) -> None:
        with self._tmpdir() as tmp:
            proc = self._run_cli("--binary", str(Path(tmp) / "does-not-exist"))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("binary not found", proc.stderr)

    def test_fails_closed_on_objdump_error(self) -> None:
        with self._tmpdir() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "codewire-orchestration"
            fake_bin.write_bytes(b"not-an-elf")
            fake_objdump = tmp_path / "fake-objdump"
            fake_objdump.write_text("#!/bin/sh\necho 'bad format' >&2\nexit 1\n", encoding="utf-8")
            fake_objdump.chmod(fake_objdump.stat().st_mode | stat.S_IXUSR)
            proc = self._run_cli("--binary", str(fake_bin), "--objdump", str(fake_objdump))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("failed with exit code 1", proc.stderr)

    def test_build_mode_invokes_cargo_profile_ci_and_scans_output(self) -> None:
        with self._tmpdir() as tmp:
            tmp_path = Path(tmp)
            target_dir = tmp_path / "target"
            cargo_log = tmp_path / "cargo.args"

            fake_cargo = tmp_path / "fake-cargo"
            fake_cargo.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                f"printf '%s\\n' \"$*\" > {str(cargo_log)!r}\n"
                "mkdir -p \"$CARGO_TARGET_DIR/ci\"\n"
                ": > \"$CARGO_TARGET_DIR/ci/codewire-orchestration\"\n",
                encoding="utf-8",
            )
            fake_cargo.chmod(fake_cargo.stat().st_mode | stat.S_IXUSR)

            fake_objdump = tmp_path / "fake-objdump"
            fake_objdump.write_text(
                "#!/bin/sh\n"
                "cat <<'EOF'\n"
                "0000000000001000 <ok_fn>:\n"
                " 1000:\tsub    $0x8000,%rsp\n"
                " 1007:\tret\n"
                "EOF\n",
                encoding="utf-8",
            )
            fake_objdump.chmod(fake_objdump.stat().st_mode | stat.S_IXUSR)

            env = dict(os.environ)
            env["CARGO_TARGET_DIR"] = str(target_dir)
            proc = self._run_cli(
                "--build",
                "--cargo",
                str(fake_cargo),
                "--objdump",
                str(fake_objdump),
                "--max-frame-bytes",
                "65536",
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                cargo_log.read_text(encoding="utf-8").strip(),
                "build --locked --profile ci -p codewire-orchestration --bin codewire-orchestration",
            )


if __name__ == "__main__":
    unittest.main()
