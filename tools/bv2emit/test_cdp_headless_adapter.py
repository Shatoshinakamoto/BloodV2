#!/usr/bin/env python3
"""Unit tests for BV2-ENT-05 `cdp_headless_adapter.py` (CCR-1, CCR-5, CCR-6)."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from typing import Any
from unittest import mock

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from cdp_headless_adapter import (
    build_cdp_launch_spec,
    compute_dhash_8x8,
    dhash_hamming_distance,
    dhash_similarity,
    diff_a11y_trees,
    is_request_allowed,
    probe_cdp_host,
    run_cdp_adapter_check,
    score_layout_diff,
    validate_loopback_url,
    verify_hwnd_unchanged,
)

BASE_CFG: dict[str, Any] = {
    "schema": "bloodv2.gui-harness-contract.v1",
    "backend": "cdp_headless",
    "focus_free": True,
    "hijack_physical_cursor": False,
    "egress_policy": "deny",
    "max_steps": 20,
    "timeout_seconds": 30,
    "max_frames": 25,
    "max_frame_bytes": 4_194_304,
    "idle_residual_mb": 0,
}


def _make_png_rgb(rows: list[list[tuple[int, int, int]]]) -> bytes:
    height = len(rows)
    width = len(rows[0])

    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    raw = bytearray()
    for row in rows:
        raw.append(0)  # Filter type None
        for r, g, b in row:
            raw.extend((r, g, b))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw)))
        + chunk(b"IEND", b"")
    )


def _gradient_grid(width: int = 18, height: int = 16, *, invert: bool = False) -> list[list[int]]:
    grid: list[list[int]] = []
    for y in range(height):
        row: list[int] = []
        for x in range(width):
            val = int((x * 255) / max(width - 1, 1))
            if invert:
                val = 255 - val
            row.append(val)
        grid.append(row)
    return grid


class _MockGuiDriver:
    def __init__(self, *, steal_after: int | None = None, leak_mb: int = 0) -> None:
        self.steal_after = steal_after
        self.leak_mb = leak_mb
        self.step = 0

    def foreground_id(self) -> str:
        if self.steal_after is not None and self.step >= self.steal_after:
            return "hwnd:stolen-focus"
        return "hwnd:user-editor-42"

    def a11y_tree(self) -> list[dict[str, Any]]:
        return [{"id": "btn-save", "role": "button", "label": "Save", "bounds": [12, 16, 80, 32]}]

    def perform(self, action: dict[str, Any]) -> dict[str, Any]:
        self.step += 1
        return {"ok": True}

    def teardown_residual_mb(self) -> int:
        return self.leak_mb


class CdpHeadlessAdapterTests(unittest.TestCase):
    def test_loopback_url_guard_allows_only_canonical_loopback_http(self) -> None:
        for good in (
            "http://127.0.0.1:8080/index.html",
            "https://localhost:3000/app?mode=test",
            "http://[::1]:5173/",
            "http://127.0.0.1/",
        ):
            parsed = validate_loopback_url(good)
            self.assertIn(parsed["host"], ("127.0.0.1", "localhost", "::1"))
            self.assertTrue(is_request_allowed(good))
        self.assertTrue(is_request_allowed("about:blank"))

        for bad in (
            "https://example.com/",
            "http://127.0.0.2:8000/",
            "http://0.0.0.0:8000/",
            "http://localhost.evil.com/",
            "http://127.0.0.1.nip.io/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://localhost./",
            "http://user:pass@127.0.0.1:8000/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>x</script>",
            "ws://127.0.0.1:9222/devtools/browser",
            "http://127.0.0.1:8080/\nX-Evil: 1",
            "http://127.0.0.1:99999/",
            "http://127.0.0.1:8080\\path",
        ):
            with self.assertRaises(ValueError, msg=f"should reject {bad!r}"):
                validate_loopback_url(bad)
            self.assertFalse(is_request_allowed(bad))

    def test_launch_spec_enforces_ccr1_and_ccr6_argv_only(self) -> None:
        spec = build_cdp_launch_spec(
            "http://127.0.0.1:4173/preview",
            BASE_CFG,
            user_data_dir=r"C:\Temp\bv2_cdp_profile",
        )
        self.assertFalse(spec["shell"])
        self.assertTrue(spec["focus_free"])
        self.assertFalse(spec["hijack_physical_cursor"])
        self.assertFalse(spec["external_fetches_allowed"])
        self.assertEqual(spec["egress_policy"], "deny")
        self.assertIn("--headless=new", spec["argv"])
        self.assertIn("--remote-debugging-address=127.0.0.1", spec["argv"])
        self.assertTrue(any(a.startswith("--host-resolver-rules=MAP * ~NOTFOUND") for a in spec["argv"]))
        self.assertEqual(spec["argv"][-1], "http://127.0.0.1:4173/preview")

        with self.assertRaises(ValueError):
            build_cdp_launch_spec("https://external.example/", BASE_CFG)
        bad_cfg = {**BASE_CFG, "focus_free": False}
        with self.assertRaises(ValueError):
            build_cdp_launch_spec("http://127.0.0.1:4173/", bad_cfg)
        with self.assertRaises(ValueError):
            build_cdp_launch_spec("http://127.0.0.1:4173/", BASE_CFG, user_data_dir="../escape")
        with self.assertRaises(ValueError):
            build_cdp_launch_spec("http://127.0.0.1:4173/", BASE_CFG, browser_path="chrome;rm")

    def test_dhash_8x8_identical_minor_and_inverted_plus_png(self) -> None:
        grad_a = _gradient_grid(18, 16, invert=False)
        grad_inv = _gradient_grid(18, 16, invert=True)
        h_a = compute_dhash_8x8(grad_a)
        h_b = compute_dhash_8x8(grad_a)
        h_inv = compute_dhash_8x8(grad_inv)
        self.assertEqual(len(h_a), 16)
        self.assertEqual(dhash_hamming_distance(h_a, h_b), 0)
        self.assertEqual(dhash_similarity(h_a, h_b), 1.0)
        self.assertEqual(dhash_hamming_distance(h_a, h_inv), 64)
        self.assertEqual(dhash_similarity(h_a, h_inv), 0.0)

        rgb_rows = [[(v, v, v) for v in row] for row in grad_a]
        png_bytes = _make_png_rgb(rgb_rows)
        self.assertEqual(compute_dhash_8x8(png_bytes), h_a)

        flat_gray = bytes(px for row in grad_a for px in row)
        self.assertEqual(compute_dhash_8x8(flat_gray, width=18, height=16, channels=1), h_a)

    def test_a11y_diff_and_layout_scorer_identical_vs_changed(self) -> None:
        tree_base = [
            {"id": "hdr", "role": "heading", "label": "Dashboard", "bounds": [0, 0, 800, 60]},
            {"id": "btn-run", "role": "button", "label": "Run", "bounds": [20, 80, 100, 36]},
        ]
        tree_shifted = [
            {"id": "hdr", "role": "heading", "label": "Dashboard", "bounds": [0, 0, 800, 60]},
            {"id": "btn-run", "role": "button", "label": "Run", "bounds": [24, 80, 100, 36]},
        ]
        tree_changed = [
            {"id": "hdr", "role": "heading", "label": "Settings", "bounds": [0, 0, 800, 60]},
            {"id": "btn-cancel", "role": "button", "label": "Cancel", "bounds": [20, 80, 100, 36]},
        ]

        grad = _gradient_grid()
        inv = _gradient_grid(invert=True)

        same = score_layout_diff(grad, grad, tree_base, tree_base)
        self.assertEqual(same["verdict"], "identical")
        self.assertTrue(same["passed"])
        self.assertEqual(same["hamming_distance"], 0)
        self.assertTrue(same["tree_diff"]["exact_match"])

        shifted = diff_a11y_trees(tree_base, tree_shifted)
        self.assertTrue(shifted["layout_shift_only"])
        self.assertEqual(shifted["added"], [])
        self.assertEqual(shifted["removed"], [])
        self.assertEqual(len(shifted["changed"]), 1)

        changed = score_layout_diff(grad, inv, tree_base, tree_changed)
        self.assertEqual(changed["verdict"], "changed")
        self.assertFalse(changed["passed"])
        self.assertEqual(changed["tree_diff"]["added"], ["id:btn-cancel"])
        self.assertEqual(changed["tree_diff"]["removed"], ["id:btn-run"])
        self.assertEqual(changed["hamming_distance"], 64)

    def test_hwnd_check_and_mock_driver_ccr1_ccr5(self) -> None:
        self.assertTrue(verify_hwnd_unchanged("hwnd:1", "hwnd:1")["focus_preserved"])
        self.assertFalse(verify_hwnd_unchanged("hwnd:1", "hwnd:2")["focus_preserved"])

        with tempfile.TemporaryDirectory() as tmp:
            res = run_cdp_adapter_check(
                "http://127.0.0.1:8080/",
                BASE_CFG,
                actions=[{"kind": "invoke_pattern", "target_id": "btn-save"}],
                driver=_MockGuiDriver(),
                out_dir=Path(tmp) / "trace",
            )
            self.assertEqual(res["status"], "mock_driver_ok")
            self.assertFalse(res["live_cdp_verified"])
            self.assertTrue(res["trace_report"]["focus_preserved"])

        with self.assertRaisesRegex(RuntimeError, "CCR-1 violation"):
            run_cdp_adapter_check(
                "http://127.0.0.1:8080/",
                BASE_CFG,
                actions=[{"kind": "click", "target_id": "btn-save"}],
                driver=_MockGuiDriver(steal_after=1),
            )
        with self.assertRaisesRegex(RuntimeError, "CCR-5 violation"):
            run_cdp_adapter_check(
                "http://127.0.0.1:8080/",
                BASE_CFG,
                actions=[{"kind": "click", "target_id": "btn-save"}],
                driver=_MockGuiDriver(leak_mb=8),
            )

    def test_graceful_skip_when_playwright_or_browser_absent(self) -> None:
        with mock.patch("cdp_headless_adapter.importlib.util.find_spec", return_value=None), mock.patch(
            "cdp_headless_adapter.shutil.which", return_value=None
        ):
            probe = probe_cdp_host(include_standard_paths=False)
            self.assertEqual(probe["status"], "playwright_and_browser_missing")
            self.assertFalse(probe["live_cdp_ready"])
            self.assertFalse(probe["live_cdp_verified"])

            res = run_cdp_adapter_check("http://127.0.0.1:8080/", BASE_CFG)
            self.assertTrue(res["skipped"])
            self.assertEqual(res["status"], "skipped_playwright_missing")
            self.assertFalse(res["live_cdp_verified"])

        with mock.patch("cdp_headless_adapter.importlib.util.find_spec", return_value=object()), mock.patch(
            "cdp_headless_adapter.shutil.which", return_value=None
        ), mock.patch("cdp_headless_adapter.Path.is_file", return_value=False):
            res2 = run_cdp_adapter_check("http://127.0.0.1:8080/", BASE_CFG)
            self.assertTrue(res2["skipped"])
            self.assertEqual(res2["status"], "skipped_browser_missing")
            self.assertFalse(res2["live_cdp_verified"])


if __name__ == "__main__":
    unittest.main()
