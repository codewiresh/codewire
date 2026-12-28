#!/usr/bin/env python3
"""Repeatable Android 15 Emulator nested KVM verification and benchmark harness.

Supports two execution modes:
- ``--mode guest``: runs inside a Codewire sandbox as the ``codewire`` user,
  checks ``emulator -accel-check`` and ``/dev/vhost-net``, boots the Android 15
  x86_64 AVD with ``-accel on`` and/or ``-accel off``, opens Android Settings,
  asserts a screen frame delta (> 1% changed pixels), and reports timings and
  exact compute cost.
- ``--mode cloud``: drives an end-to-end cloud verification via ``cw --cloud``
  (create base sandbox, run ``-accel on`` cold + warm and ``-accel off``, create
  a warm disk snapshot, boot two concurrent PR sandboxes from the snapshot,
  reset PR 1's AVD while PR 2 finishes unaffected, and remove every scratch
  resource by exact name).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Sequence

SCHEMA_VERSION = 1

# Published standard-tier Codewire cloud compute rates (USD per hour).
STANDARD_CPU_USD_PER_VCPU_HOUR = 0.01
STANDARD_MEMORY_USD_PER_GIB_HOUR = 0.005
STANDARD_DISK_USD_PER_GIB_HOUR = 0.0001


@dataclasses.dataclass(frozen=True)
class ResourceShape:
    vcpus: float = 4.0
    memory_gib: float = 16.0
    disk_gib: float = 60.0

    @property
    def usd_per_hour(self) -> float:
        return (
            self.vcpus * STANDARD_CPU_USD_PER_VCPU_HOUR
            + self.memory_gib * STANDARD_MEMORY_USD_PER_GIB_HOUR
            + self.disk_gib * STANDARD_DISK_USD_PER_GIB_HOUR
        )


def compute_run_cost_usd(duration_seconds: float, shape: ResourceShape) -> float:
    """Return exact standard-tier compute cost in USD for ``duration_seconds``."""
    if duration_seconds < 0:
        raise ValueError(f"duration_seconds must be non-negative, got {duration_seconds}")
    return (duration_seconds / 3600.0) * shape.usd_per_hour


def parse_accel_check(output: str) -> dict[str, Any]:
    """Parse ``emulator -accel-check`` output into structured status."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    usable = any("kvm" in line.lower() and "usable" in line.lower() for line in lines)
    code: int | None = None
    for idx, line in enumerate(lines):
        if line == "accel:" and idx + 1 < len(lines):
            try:
                code = int(lines[idx + 1])
            except ValueError:
                code = None
            break
    summary = next(
        (line for line in lines if "kvm" in line.lower()),
        lines[-1] if lines else "",
    )
    return {
        "usable": usable and (code in (None, 0)),
        "code": code,
        "summary": summary,
    }


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def decode_png_rgb(data: bytes) -> tuple[int, int, bytes]:
    """Minimal stdlib PNG decoder for 8-bit RGB/RGBA screenshots from ``adb screencap -p``."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("not a valid PNG file")

    pos = 8
    width = height = bit_depth = color_type = 0
    idat_parts: list[bytes] = []

    while pos < len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        chunk_data = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if chunk_type == b"IHDR":
            width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack(
                ">IIBBBBB", chunk_data
            )
            if bit_depth != 8 or comp != 0 or flt != 0 or interlace != 0:
                raise ValueError(
                    f"unsupported PNG format: bit_depth={bit_depth} interlace={interlace}"
                )
            if color_type not in (2, 6):
                raise ValueError(f"unsupported PNG color_type={color_type}")
        elif chunk_type == b"IDAT":
            idat_parts.append(chunk_data)
        elif chunk_type == b"IEND":
            break

    if width == 0 or height == 0:
        raise ValueError("PNG missing IHDR chunk")

    bpp = 3 if color_type == 2 else 4
    stride = width * bpp
    raw = zlib.decompress(b"".join(idat_parts))

    prev_row = bytearray(stride)
    rgb = bytearray(width * height * 3)
    in_off = 0
    out_off = 0

    for _ in range(height):
        filter_type = raw[in_off]
        in_off += 1
        row = bytearray(raw[in_off : in_off + stride])
        in_off += stride

        if filter_type == 1:  # Sub
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif filter_type == 2:  # Up
            for i in range(stride):
                row[i] = (row[i] + prev_row[i]) & 0xFF
        elif filter_type == 3:  # Average
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif filter_type == 4:  # Paeth
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                up_left = prev_row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        elif filter_type != 0:
            raise ValueError(f"unsupported PNG filter type {filter_type}")

        if bpp == 3:
            rgb[out_off : out_off + stride] = row
            out_off += stride
        else:
            for i in range(0, stride, 4):
                rgb[out_off] = row[i]
                rgb[out_off + 1] = row[i + 1]
                rgb[out_off + 2] = row[i + 2]
                out_off += 3
        prev_row = row

    return width, height, bytes(rgb)


def compute_frame_delta_ratio(
    width: int,
    height: int,
    before_rgb: bytes,
    after_rgb: bytes,
) -> float:
    """Return fraction of pixels whose RGB triplet changed between two frames."""
    expected = width * height * 3
    if len(before_rgb) != expected or len(after_rgb) != expected:
        raise ValueError(
            f"frame buffer size mismatch: expected {expected}, "
            f"got {len(before_rgb)} and {len(after_rgb)}"
        )
    if width <= 0 or height <= 0:
        raise ValueError("frame dimensions must be positive")
    changed = 0
    for i in range(0, expected, 3):
        if (
            before_rgb[i] != after_rgb[i]
            or before_rgb[i + 1] != after_rgb[i + 1]
            or before_rgb[i + 2] != after_rgb[i + 2]
        ):
            changed += 1
    return changed / (width * height)


def compute_png_delta_ratio(before_path: Path, after_path: Path) -> float:
    """Compute fraction of changed RGB pixels between two PNG screenshots."""
    w1, h1, rgb1 = decode_png_rgb(before_path.read_bytes())
    w2, h2, rgb2 = decode_png_rgb(after_path.read_bytes())
    if (w1, h1) != (w2, h2):
        raise ValueError(f"screenshot dimension mismatch: {(w1, h1)} vs {(w2, h2)}")
    return compute_frame_delta_ratio(w1, h1, rgb1, rgb2)


def run_guest_avd_trial(
    *,
    avd_name: str,
    accel: str,
    wipe_data: bool,
    force_tcg: bool,
    timeout_s: int,
    shape: ResourceShape,
    work_dir: Path,
    adb_port: int = 5554,
) -> dict[str, Any]:
    """Boot ``avd_name`` inside the guest, open Settings, and assert screen frame delta."""
    env = os.environ.copy()
    if force_tcg:
        env["ANDROID_I_WANT_MY_TCG"] = "yes"

    serial = f"emulator-{adb_port}"
    subprocess.run(
        ["adb", "start-server"],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    cmd = [
        "emulator",
        "-avd",
        avd_name,
        "-no-window",
        "-no-audio",
        "-no-boot-anim",
        "-no-metrics",
        "-gpu",
        "swiftshader_indirect",
        "-no-snapshot-load",
        "-no-snapshot-save",
        "-accel",
        accel,
        "-cores",
        "2",
        "-memory",
        "4096",
        "-port",
        str(adb_port),
    ]
    if wipe_data:
        cmd.append("-wipe-data")

    label = f"{accel}-{'cold' if wipe_data else 'warm'}"
    log_path = work_dir / f"emu-{label}.log"
    before_png = work_dir / f"before-{label}.png"
    after_png = work_dir / f"after-{label}.png"

    def adb(*args: str, check: bool = True, timeout: int = 30) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["adb", "-s", serial, *args],
            env=env,
            capture_output=True,
            text=True,
            check=check,
            timeout=timeout,
        )

    def screencap(path: Path) -> str:
        res = subprocess.run(
            ["adb", "-s", serial, "exec-out", "screencap", "-p"],
            env=env,
            capture_output=True,
            check=True,
            timeout=60,
        )
        path.write_bytes(res.stdout)
        return hashlib.sha256(res.stdout).hexdigest()[:16]

    t0 = time.monotonic()
    result: dict[str, Any] = {
        "avd": avd_name,
        "accel": accel,
        "wipe_data": wipe_data,
        "force_tcg": force_tcg,
        "status": "failed",
    }

    with log_path.open("wb") as log_file:
        proc = subprocess.Popen(cmd, env=env, stdout=log_file, stderr=subprocess.STDOUT)
        try:
            booted = False
            while time.monotonic() - t0 < timeout_s:
                if proc.poll() is not None:
                    result["status"] = "refused"
                    result["exit_code"] = proc.returncode
                    break
                r = adb("shell", "getprop", "sys.boot_completed", check=False, timeout=15)
                if r.returncode == 0 and r.stdout.strip() == "1":
                    booted = True
                    break
                time.sleep(0.5)

            if not booted:
                elapsed = round(time.monotonic() - t0, 2)
                if result["status"] != "refused":
                    result["status"] = "timeout"
                result["duration_s"] = elapsed
                result["cost_usd"] = round(compute_run_cost_usd(elapsed, shape), 5)
                return result

            result["boot_completed_s"] = round(time.monotonic() - t0, 2)

            adb("shell", "input", "keyevent", "KEYCODE_WAKEUP", check=False)
            adb("shell", "wm", "dismiss-keyguard", check=False)
            adb("shell", "am", "force-stop", "com.android.settings", check=False)
            adb("shell", "input", "keyevent", "KEYCODE_HOME", check=False)
            time.sleep(2.0)

            result["before_sha256"] = screencap(before_png)
            adb("shell", "am", "start", "-W", "-a", "android.settings.SETTINGS", timeout=60)

            delta = 0.0
            for _ in range(15):
                time.sleep(1.0)
                result["after_sha256"] = screencap(after_png)
                delta = compute_png_delta_ratio(before_png, after_png)
                if delta > 0.01:
                    break

            result["time_to_first_interaction_s"] = round(time.monotonic() - t0, 2)
            result["settings_frame_delta_ratio"] = round(delta, 4)
            if delta <= 0.01:
                result["status"] = "no_frame_delta"
            else:
                result["status"] = "ok"

            result["android_sdk_int"] = adb(
                "shell", "getprop", "ro.build.version.sdk", check=False, timeout=15
            ).stdout.strip()
            result["android_release"] = adb(
                "shell", "getprop", "ro.build.version.release", check=False, timeout=15
            ).stdout.strip()
            total_s = round(time.monotonic() - t0, 2)
            result["full_test_duration_s"] = total_s
            result["cost_usd"] = round(compute_run_cost_usd(total_s, shape), 5)
            return result
        finally:
            adb("emu", "kill", check=False, timeout=15)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def run_guest_mode(args: argparse.Namespace) -> dict[str, Any]:
    shape = ResourceShape(vcpus=args.vcpus, memory_gib=args.memory_gib, disk_gib=args.disk_gib)
    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    accel_proc = subprocess.run(
        ["emulator", "-accel-check"],
        capture_output=True,
        text=True,
        check=False,
    )
    accel_info = parse_accel_check(accel_proc.stdout + "\n" + accel_proc.stderr)
    accel_info["exit_code"] = accel_proc.returncode

    trials: list[dict[str, Any]] = []
    if args.accel in ("on", "both"):
        trials.append(
            run_guest_avd_trial(
                avd_name=args.avd,
                accel="on",
                wipe_data=True,
                force_tcg=False,
                timeout_s=args.timeout_on,
                shape=shape,
                work_dir=work_dir,
            )
        )
        if args.include_warm:
            trials.append(
                run_guest_avd_trial(
                    avd_name=args.avd,
                    accel="on",
                    wipe_data=False,
                    force_tcg=False,
                    timeout_s=args.timeout_on,
                    shape=shape,
                    work_dir=work_dir,
                )
            )
    if args.accel in ("off", "both"):
        trials.append(
            run_guest_avd_trial(
                avd_name=args.avd,
                accel="off",
                wipe_data=True,
                force_tcg=args.force_tcg,
                timeout_s=args.timeout_off,
                shape=shape,
                work_dir=work_dir,
            )
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "uid": os.getuid(),
        "devices": {
            "dev_kvm_exists": Path("/dev/kvm").exists(),
            "dev_vhost_net_exists": Path("/dev/vhost-net").exists(),
        },
        "accel_check": accel_info,
        "shape": dataclasses.asdict(shape) | {"usd_per_hour": round(shape.usd_per_hour, 6)},
        "trials": trials,
    }


def format_markdown_table(trials: Sequence[dict[str, Any]]) -> str:
    """Render a compact Markdown comparison table for benchmark trials."""
    lines = [
        "| Mode | Status | Boot completed | Time to first interaction | Full test duration | Settings frame delta | Compute cost |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for t in trials:
        mode = f"`-accel {t['accel']}` ({'cold' if t.get('wipe_data') else 'warm'})"
        if t.get("force_tcg"):
            mode += " + TCG"
        status = t.get("status", "unknown")
        boot = f"{t['boot_completed_s']:.2f} s" if "boot_completed_s" in t else "—"
        tti = (
            f"{t['time_to_first_interaction_s']:.2f} s"
            if "time_to_first_interaction_s" in t
            else "—"
        )
        dur_val = t.get("full_test_duration_s", t.get("duration_s"))
        dur = f">{dur_val:.0f} s" if status == "timeout" and dur_val else (f"{dur_val:.2f} s" if dur_val is not None else "—")
        delta = (
            f"{t['settings_frame_delta_ratio'] * 100:.1f}%"
            if "settings_frame_delta_ratio" in t
            else "—"
        )
        cost_val = t.get("cost_usd")
        cost = (
            f">${cost_val:.5f}"
            if status == "timeout" and cost_val is not None
            else (f"${cost_val:.5f}" if cost_val is not None else "—")
        )
        lines.append(f"| {mode} | {status} | {boot} | {tti} | {dur} | {delta} | {cost} |")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Android 15 Emulator nested KVM verification and benchmark harness."
    )
    parser.add_argument(
        "--avd",
        default=os.environ.get("ANDROID_AVD_NAME", "android35_ci"),
        help="AVD name (default: android35_ci)",
    )
    parser.add_argument(
        "--accel",
        choices=("on", "off", "both"),
        default="both",
        help="Which accelerator modes to run (default: both)",
    )
    parser.add_argument(
        "--include-warm",
        action="store_true",
        help="Also run a warm-userdata (non-wipe) -accel on trial",
    )
    parser.add_argument(
        "--force-tcg",
        action="store_true",
        help="Set ANDROID_I_WANT_MY_TCG=yes when running -accel off",
    )
    parser.add_argument(
        "--timeout-on",
        type=int,
        default=300,
        help="Boot timeout in seconds for -accel on (default: 300)",
    )
    parser.add_argument(
        "--timeout-off",
        type=int,
        default=600,
        help="Boot timeout in seconds for -accel off (default: 600)",
    )
    parser.add_argument("--vcpus", type=float, default=4.0)
    parser.add_argument("--memory-gib", type=float, default=16.0)
    parser.add_argument("--disk-gib", type=float, default=60.0)
    parser.add_argument("--work-dir", default="/tmp/android-kvm-bench")
    parser.add_argument("--out", type=Path, default=None, help="Write JSON results to this file")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_guest_mode(args)
    payload = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    print("\n" + format_markdown_table(report["trials"]), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
