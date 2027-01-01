#!/usr/bin/env python3
"""Unit tests for BV2-ENT-11 & BV2-ENT-15 (repro_gate.py)."""
from __future__ import annotations

import unittest

from repro_gate import verify_two_build_repro


class TestReproGate(unittest.TestCase):
    def test_two_build_sha256_bit_identity(self) -> None:
        doc = {
            "schema": "bloodv2.ir.v2",
            "module": "repro_mod",
            "overflow_mode": "checked_trap",
            "functions": [{"name": "repro_fn", "body": {"kind": "for_range", "start": 0, "end": 5}}],
        }
        res = verify_two_build_repro(doc)
        self.assertTrue(res["ok"])
        for tgt, info in res["targets"].items():
            self.assertTrue(info["deterministic"], f"Non-deterministic target: {tgt}")
            self.assertEqual(len(info["sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
