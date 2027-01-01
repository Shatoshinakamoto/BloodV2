#!/usr/bin/env python3
"""Unit tests for BV2-ENT-12 `polycc_parity_runner.py`."""
from __future__ import annotations

import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from polycc_parity_runner import (
    DEFAULT_ENABLED,
    build_sample_modules,
    lower_module_to_c23_devcheck,
    probe_polycc_compilers,
    run_polycc_parity_matrix,
)


class PolyccParityRunnerTests(unittest.TestCase):
    def test_sample_modules_count_and_uniqueness(self) -> None:
        mods = build_sample_modules()
        self.assertEqual(len(mods), 20)
        names = [m["module"] for m in mods]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(sum(1 for m in mods if m["schema"] == "bloodv2.ir.v1"), 14)
        self.assertEqual(sum(1 for m in mods if m["schema"] == "bloodv2.ir.v2"), 6)
        self.assertFalse(DEFAULT_ENABLED)

    def test_enforces_opt_in_and_blocks_release_slot(self) -> None:
        mods = build_sample_modules()
        with self.assertRaises(ValueError):
            run_polycc_parity_matrix(mods[:2], opt_in=False, slot="dev_check")
        with self.assertRaises(ValueError):
            run_polycc_parity_matrix(mods[:2], opt_in=True, slot="release")
        with self.assertRaises(ValueError):
            lower_module_to_c23_devcheck(mods[14], opt_in=False, slot="dev_check")
        with self.assertRaises(ValueError):
            lower_module_to_c23_devcheck(mods[14], opt_in=True, slot="release")

    def test_rejects_non_empty_needs_on_v1_and_v2(self) -> None:
        mods = build_sample_modules()
        dirty_v2 = {
            **mods[14],
            "functions": [{**mods[14]["functions"][0], "needs": ["fs.read"]}],
        }
        with self.assertRaises(ValueError):
            lower_module_to_c23_devcheck(dirty_v2, opt_in=True, slot="dev_check")

    def test_full_20_module_matrix_with_host_compilers_and_absent_ftlc(self) -> None:
        mods = build_sample_modules()
        has_ftlc = shutil.which("ftlc") is not None
        has_clang = shutil.which("clang") is not None
        has_gcc = shutil.which("gcc") is not None

        report = run_polycc_parity_matrix(mods, opt_in=True, slot="dev_check")
        self.assertTrue(report["dev_check_only"])
        self.assertEqual(report["module_count"], 20)
        self.assertEqual(report["v1_count"], 14)
        self.assertEqual(report["v2_count"], 6)
        self.assertEqual(report["failed_modules"], 0)
        self.assertEqual(report["passed_modules"], 20)

        if not has_ftlc:
            self.assertFalse(report["live_ftlc_verified"])
            self.assertEqual(report["ftlc_skipped_modules"], 20)
            self.assertEqual(report["speedup_gate_2x_status"], "not_measured_ftlc_absent")
            self.assertIsNone(report["speedup_ratio_vs_release"])
        if has_clang:
            self.assertTrue(all(r["clang"]["status"] == "ok" and r["clang"]["obj_bytes"] > 0 for r in report["modules"]))
        if has_gcc:
            self.assertTrue(all(r["gcc"]["status"] == "ok" and r["gcc"]["obj_bytes"] > 0 for r in report["modules"]))

    def test_graceful_absent_ftlc_even_when_all_compilers_missing(self) -> None:
        with mock.patch("polycc_parity_runner.shutil.which", return_value=None), mock.patch(
            "polycc_exp.shutil.which", return_value=None
        ):
            comp = probe_polycc_compilers()
            self.assertIsNone(comp["ftlc"])
            self.assertIsNone(comp["clang"])
            self.assertIsNone(comp["gcc"])

            report = run_polycc_parity_matrix(build_sample_modules()[:3], opt_in=True, slot="dev_check")
            self.assertEqual(report["passed_modules"], 3)
            self.assertEqual(report["failed_modules"], 0)
            self.assertFalse(report["live_ftlc_verified"])
            self.assertEqual(report["ftlc_skipped_modules"], 3)
            self.assertEqual(report["modules"][0]["parity_status"], "no_compilers_installed")


if __name__ == "__main__":
    unittest.main()
