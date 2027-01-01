#!/usr/bin/env python3
"""Tests for Route C Phase 2 experimental polycc-exp driver."""
from __future__ import annotations

import unittest

from polycc_exp import lower_bv2_to_c23_devcheck, run_c23_parity_check

SAMPLE_IR = {
    "schema": "bloodv2.ir.v1",
    "module": "polycc_leaf",
    "functions": [
        {
            "name": "clamp_add",
            "params": [{"name": "a", "type": "i64"}, {"name": "b", "type": "i64"}],
            "return_type": "i64",
            "requires": [{"left": {"kind": "var", "name": "a"}, "op": ">=", "right": {"kind": "int", "value": 0}}],
            "needs": [],
            "fails": [],
            "body": {"kind": "add", "left": {"kind": "var", "name": "a"}, "right": {"kind": "var", "name": "b"}},
        }
    ],
    "entry": {"function": "clamp_add", "args": [3, 4]},
}


class PolyccExpTests(unittest.TestCase):
    def test_requires_opt_in_and_blocks_release_slot(self) -> None:
        with self.assertRaises(ValueError):
            lower_bv2_to_c23_devcheck(SAMPLE_IR, opt_in=False, slot="dev_check")
        with self.assertRaises(ValueError):
            lower_bv2_to_c23_devcheck(SAMPLE_IR, opt_in=True, slot="release")

    def test_emits_devcheck_banner_and_passes_host_compiler_parity(self) -> None:
        src = lower_bv2_to_c23_devcheck(SAMPLE_IR, opt_in=True, slot="dev_check")
        self.assertIn("DEV-CHECK ONLY", src)
        res = run_c23_parity_check(SAMPLE_IR, opt_in=True, slot="dev_check")
        self.assertTrue(res["dev_check_only"])
        self.assertIn(res["release_fallback_status"], ("ok", "skipped_not_installed"))


if __name__ == "__main__":
    unittest.main()
