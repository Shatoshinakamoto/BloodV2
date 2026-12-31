#!/usr/bin/env python3
"""Unit test for BloodV2 Phase 2 edition drift matrix (C99..C23, Rust 2021/2024, Java 17/21/25)."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from bv2parse import parse_bv2
from edition_drift import DEFAULT_EDITIONS, run_drift_matrix

ROOT = Path(__file__).resolve().parents[2]
MATH_JSON = ROOT / "examples" / "bv2" / "math_guard.bv2.json"
KERNEL_BV2 = ROOT / "examples" / "bv2" / "kernel_mmio_guard.bv2"
RS_GUARD_BV2 = ROOT / "examples" / "bv2" / "rs_shard_guard.bv2"
ASYM_UPLINK_BV2 = ROOT / "examples" / "bv2" / "asym_uplink_guard.bv2"
V5_GUARDS = (
    ("mttdl_guard", ROOT / "examples" / "bv2" / "mttdl_guard.bv2"),
    ("wear_tbw_guard", ROOT / "examples" / "bv2" / "wear_tbw_guard.bv2"),
    ("root_budget_guard", ROOT / "examples" / "bv2" / "root_budget_guard.bv2"),
    ("kv_batch_intensity", ROOT / "examples" / "bv2" / "kv_batch_intensity.bv2"),
    ("fair_fee_guard", ROOT / "examples" / "bv2" / "fair_fee_guard.bv2"),
)


class EditionDriftTest(unittest.TestCase):
    def test_math_guard_and_kernel_pass_all_installed_editions(self) -> None:
        editions = json.loads(DEFAULT_EDITIONS.read_text(encoding="utf-8"))
        for doc in (json.loads(MATH_JSON.read_text(encoding="utf-8")), parse_bv2(KERNEL_BV2.read_text(encoding="utf-8"))):
            receipt = run_drift_matrix(doc, editions)
            self.assertEqual(receipt["failed"], 0, msg=json.dumps(receipt, indent=2))
            self.assertGreaterEqual(receipt["passed"], 18)

    def test_rs_shard_guard_parses_and_passes_all_installed_editions(self) -> None:
        editions = json.loads(DEFAULT_EDITIONS.read_text(encoding="utf-8"))
        doc = parse_bv2(RS_GUARD_BV2.read_text(encoding="utf-8"))
        self.assertEqual(doc["module"], "rs_shard_guard")
        self.assertEqual(doc["functions"][0]["needs"], [])
        self.assertEqual(doc["functions"][0]["fails"], [])
        self.assertGreaterEqual(len(doc["functions"][0].get("requires", [])), 8)
        receipt = run_drift_matrix(doc, editions)
        self.assertEqual(receipt["failed"], 0, msg=json.dumps(receipt, indent=2))
        self.assertGreaterEqual(receipt["passed"], 18)

    def test_asym_uplink_guard_parses_and_passes_all_installed_editions(self) -> None:
        editions = json.loads(DEFAULT_EDITIONS.read_text(encoding="utf-8"))
        doc = parse_bv2(ASYM_UPLINK_BV2.read_text(encoding="utf-8"))
        self.assertEqual(doc["module"], "asym_uplink_guard")
        self.assertEqual(doc["functions"][0]["needs"], [])
        self.assertEqual(doc["functions"][0]["fails"], [])
        self.assertEqual(len(doc["functions"][0].get("requires", [])), 8)
        self.assertEqual(doc["entry"], {"function": "safe_uplink_headroom_mbps", "args": [300, 30, 15]})
        receipt = run_drift_matrix(doc, editions)
        self.assertEqual(receipt["failed"], 0, msg=json.dumps(receipt, indent=2))
        self.assertGreaterEqual(receipt["passed"], 18)

    def test_whitepaper_v5_guards_pass_all_installed_editions(self) -> None:
        editions = json.loads(DEFAULT_EDITIONS.read_text(encoding="utf-8"))
        for mod_name, path in V5_GUARDS:
            doc = parse_bv2(path.read_text(encoding="utf-8"))
            self.assertEqual(doc["module"], mod_name)
            self.assertEqual(doc["functions"][0]["needs"], [])
            self.assertEqual(doc["functions"][0]["fails"], [])
            receipt = run_drift_matrix(doc, editions)
            self.assertEqual(receipt["failed"], 0, msg=f"{mod_name}: {json.dumps(receipt, indent=2)}")
            self.assertGreaterEqual(receipt["passed"], 18)

    def test_multi_fn_module_passes_strict_unused_checks(self) -> None:
        editions = json.loads(DEFAULT_EDITIONS.read_text(encoding="utf-8"))
        doc = {
            "schema": "bloodv2.ir.v1",
            "module": "multi_fn_guard",
            "functions": [
                {
                    "name": "primary_sum",
                    "params": [{"name": "a", "type": "i64"}, {"name": "b", "type": "i64"}],
                    "return_type": "i64",
                    "needs": [],
                    "fails": [],
                    "requires": [],
                    "body": {"kind": "add", "left": {"kind": "var", "name": "a"}, "right": {"kind": "var", "name": "b"}},
                },
                {
                    "name": "secondary_helper",
                    "params": [{"name": "x", "type": "i64"}],
                    "return_type": "i64",
                    "needs": [],
                    "fails": [],
                    "requires": [],
                    "body": {"kind": "mul", "left": {"kind": "var", "name": "x"}, "right": {"kind": "int", "value": 2}},
                },
            ],
            "entry": {"function": "primary_sum", "args": [20, 22]},
        }
        receipt = run_drift_matrix(doc, editions)
        self.assertEqual(receipt["failed"], 0, msg=json.dumps(receipt, indent=2))
        self.assertGreaterEqual(receipt["passed"], 18)


if __name__ == "__main__":
    unittest.main()
