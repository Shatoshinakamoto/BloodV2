#!/usr/bin/env python3
"""Tests for BloodV2 built-in LLM debugger, stack-trace mapper & auto-audit suite."""
from __future__ import annotations

import unittest

import bv2_debug
import bv2emit
import bv2parse
import adapter_stamp

SAMPLE = """\
module budget_mod;
#[profile(hosted)]
fn remaining_budget(cap: i64, used: i64) -> i64 needs [] fails [] requires(used >= 0) requires(cap >= used) { cap - used }
entry remaining_budget(100, 58);
"""


class Bv2DebugTests(unittest.TestCase):
    def test_trace_ir_positive_and_negative_frames(self) -> None:
        doc = bv2parse.parse_bv2(SAMPLE)
        ok = bv2_debug.trace_ir(doc)
        self.assertEqual(ok["status"], "ok")
        self.assertEqual(ok["return_value"], 42)
        self.assertEqual(len(ok["requires_checks"]), 2)

        bad = bv2_debug.trace_ir(doc, args=[10, 25])
        self.assertEqual(bad["status"], "requires_violated")
        self.assertEqual(bad["frames"][0]["bv2_guard_index"], 1)
        self.assertIn("10 >= 25 -> false", bad["frames"][0]["evaluated"])

    def test_source_map_rewrites_native_diagnostic(self) -> None:
        doc = bv2parse.parse_bv2(SAMPLE)
        py_src = adapter_stamp.stamp_adapter(bv2emit.emit(doc, "python"), doc, comment_prefix="#")
        smap = bv2_debug.build_source_map(doc, py_src, "python")
        mapped = bv2_debug.map_native_diagnostic("Traceback line 5: ValueError: requires violated", smap)
        self.assertEqual(mapped["module"], "budget_mod")
        self.assertTrue(len(mapped["bv2_frames"]) >= 1)

    def test_auto_audit_runs_boundary_sweep_and_native_parity(self) -> None:
        report = bv2_debug.auto_audit(SAMPLE, target_langs=["python", "ts", "c"], run_native=True)
        self.assertEqual(report["verdict"], "pass")
        self.assertGreaterEqual(report["cases_run"], 5)
        self.assertEqual({p["lang"] for p in report["native_parity"]}, {"python", "ts", "c"})
        for p in report["native_parity"]:
            self.assertEqual(p["status"], "pass")


if __name__ == "__main__":
    unittest.main()
