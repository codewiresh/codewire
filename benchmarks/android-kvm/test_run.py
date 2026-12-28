#!/usr/bin/env python3
"""Unit tests for the Android 15 nested KVM benchmark harness and preset assets."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from run import (
    ResourceShape,
    compute_frame_delta_ratio,
    compute_png_delta_ratio,
    compute_run_cost_usd,
    decode_png_rgb,
    format_markdown_table,
    parse_accel_check,
)

BENCH_DIR = Path(__file__).resolve().parent


def _encode_rgb_png(width: int, height: int, rgb: bytes) -> bytes:
    """Encode an uncompressed-filter (type 0) 8-bit RGB PNG for tests."""
    def chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    stride = width * 3
    scanlines = bytearray()
    for y in range(height):
        scanlines.append(0)
        scanlines.extend(rgb[y * stride : (y + 1) * stride])
    idat = zlib.compress(bytes(scanlines))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


class AndroidKvmBenchmarkTests(unittest.TestCase):
    def test_standard_cost_matches_rate_schedule(self) -> None:
        shape = ResourceShape(vcpus=4, memory_gib=16, disk_gib=60)
        # 4 * $0.01 + 16 * $0.005 + 60 * $0.0001 = $0.126 / hr
        self.assertAlmostEqual(shape.usd_per_hour, 0.126, places=6)
        self.assertAlmostEqual(compute_run_cost_usd(3600.0, shape), 0.126, places=6)
        # Warm run: 74.74 s -> $0.00262
        self.assertAlmostEqual(compute_run_cost_usd(74.74, shape), 0.0026159, places=6)
        # Cold run: 96.82 s -> $0.00339
        self.assertAlmostEqual(compute_run_cost_usd(96.82, shape), 0.0033887, places=6)
        # Timed-out TCG run: 600 s -> $0.02100
        self.assertAlmostEqual(compute_run_cost_usd(600.0, shape), 0.021, places=6)

    def test_negative_duration_rejected(self) -> None:
        with self.assertRaises(ValueError):
            compute_run_cost_usd(-1.0, ResourceShape())

    def test_parse_accel_check_usable_and_missing(self) -> None:
        ok = parse_accel_check("accel:\n0\nKVM (version 12) is installed and usable.\naccel\n")
        self.assertTrue(ok["usable"])
        self.assertEqual(ok["code"], 0)
        self.assertIn("KVM (version 12)", ok["summary"])

        missing = parse_accel_check("accel:\n1\nKVM is not installed on this machine.\naccel\n")
        self.assertFalse(missing["usable"])
        self.assertEqual(missing["code"], 1)

    def test_png_decode_and_frame_delta_ratio(self) -> None:
        black = bytes([0, 0, 0] * 4)
        half_white = bytes([255, 255, 255] * 2 + [0, 0, 0] * 2)
        all_white = bytes([255, 255, 255] * 4)

        self.assertEqual(compute_frame_delta_ratio(2, 2, black, black), 0.0)
        self.assertAlmostEqual(compute_frame_delta_ratio(2, 2, black, half_white), 0.5)
        self.assertEqual(compute_frame_delta_ratio(2, 2, black, all_white), 1.0)

        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "before.png"
            p2 = Path(tmp) / "after.png"
            p1.write_bytes(_encode_rgb_png(2, 2, black))
            p2.write_bytes(_encode_rgb_png(2, 2, half_white))
            w, h, rgb = decode_png_rgb(p2.read_bytes())
            self.assertEqual((w, h, rgb), (2, 2, half_white))
            self.assertAlmostEqual(compute_png_delta_ratio(p1, p2), 0.5)

    def test_format_markdown_table(self) -> None:
        table = format_markdown_table(
            [
                {
                    "accel": "on",
                    "wipe_data": False,
                    "status": "ok",
                    "boot_completed_s": 45.18,
                    "time_to_first_interaction_s": 67.81,
                    "full_test_duration_s": 74.74,
                    "settings_frame_delta_ratio": 1.0,
                    "cost_usd": 0.00262,
                },
                {
                    "accel": "off",
                    "wipe_data": True,
                    "force_tcg": True,
                    "status": "timeout",
                    "duration_s": 600.0,
                    "cost_usd": 0.021,
                },
            ]
        )
        self.assertIn("`-accel on` (warm)", table)
        self.assertIn("$0.00262", table)
        self.assertIn(">600 s", table)
        self.assertIn(">$0.02100", table)

    def test_preset_yaml_and_recorded_results_are_consistent(self) -> None:
        yaml_text = (BENCH_DIR / "codewire.yaml").read_text(encoding="utf-8")
        for required in (
            "image: workspace",
            "ANDROID_SDK_ROOT: /home/codewire/android-sdk",
            "ANDROID_AVD_HOME: /home/codewire/.android/avd",
            "GRADLE_USER_HOME: /workspace/.gradle",
            "system-images;android-35;google_apis;x86_64",
            "openjdk-17-jdk-headless",
        ):
            self.assertIn(required, yaml_text)

        results_path = BENCH_DIR / "results" / "2026-12-28-metal-v2-android15.json"
        data = json.loads(results_path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], 1)
        self.assertTrue(data["devices"]["dev_kvm_exists"])
        self.assertFalse(data["devices"]["dev_vhost_net_exists"])
        self.assertTrue(data["accel_check"]["usable"])
        self.assertTrue(data["concurrent_pr_isolation"]["passed"])


if __name__ == "__main__":
    unittest.main()
