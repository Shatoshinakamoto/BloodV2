#!/usr/bin/env python3
"""Tests for BV2-ENT-19 generated-adapter hash stamp & drift guard."""
from __future__ import annotations

import unittest

from adapter_stamp import ir_canonical_sha256, stamp_adapter, verify_adapter_stamp

IR_V1 = {"schema": "bloodv2.ir.v1", "module": "leaf", "functions": [{"name": "f"}]}
IR_V2 = {"schema": "bloodv2.ir.v1", "module": "leaf", "functions": [{"name": "g"}]}


class AdapterStampTests(unittest.TestCase):
    def test_stamp_and_verify_match_across_comment_styles(self) -> None:
        for prefix in ("//", "#", "--", "/*"):
            stamped = stamp_adapter("fn f() {}\n", IR_V1, comment_prefix=prefix)
            res = verify_adapter_stamp(stamped, IR_V1)
            self.assertTrue(res["ok"], f"prefix {prefix}: {res}")
            self.assertEqual(res["found"], ir_canonical_sha256(IR_V1))

    def test_detects_missing_stamp_and_ir_drift(self) -> None:
        self.assertEqual(verify_adapter_stamp("fn f() {}\n", IR_V1)["reason"], "missing_stamp")
        stamped = stamp_adapter("fn f() {}\n", IR_V1)
        drift = verify_adapter_stamp(stamped, IR_V2)
        self.assertFalse(drift["ok"])
        self.assertEqual(drift["reason"], "ir_drift")

    def test_rejects_bad_comment_prefix(self) -> None:
        with self.assertRaises(ValueError):
            stamp_adapter("x", IR_V1, comment_prefix="<script>")


if __name__ == "__main__":
    unittest.main()
