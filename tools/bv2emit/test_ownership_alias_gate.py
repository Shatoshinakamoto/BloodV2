#!/usr/bin/env python3
"""Unit tests for BV2-ENT-01 & BV2-ENT-02 (`ownership_alias_gate.py`)."""
from __future__ import annotations

import unittest

from ownership_alias_gate import (
    check_crypto_production_gate,
    verify_ownership_and_aliases,
)


def _ir(ops: list[dict], *, slots: list[dict] | None = None, regions: list[dict] | None = None) -> dict:
    return {
        "schema": "bloodv2.ir.v2",
        "module": "own_test_mod",
        "functions": [
            {
                "name": "kernel_fn",
                "ownership": {
                    "regions": regions
                    if regions is not None
                    else [{"name": "fn_root", "depth": 0}, {"name": "inner", "depth": 1}],
                    "slots": slots
                    if slots is not None
                    else [
                        {"name": "buf", "region": "fn_root", "mode": "owned", "copy": False},
                        {"name": "local_slot", "region": "inner", "mode": "inline_slot", "copy": False},
                    ],
                    "ops": ops,
                },
                "body": {"kind": "for_range", "start": 0, "end": 4},
            }
        ],
    }


class OwnershipAliasGateTests(unittest.TestCase):
    def test_valid_shared_loans_and_rebind_after_end(self) -> None:
        doc = _ir(
            [
                {"op": "borrow", "loan": "s1", "slot": "buf", "kind": "shared", "region": "inner"},
                {"op": "borrow", "loan": "s2", "slot": "buf", "kind": "shared", "region": "inner"},
                {"op": "end_loan", "loan": "s1"},
                {"op": "end_loan", "loan": "s2"},
                {"op": "borrow", "loan": "m1", "slot": "buf", "kind": "mut", "region": "inner"},
                {"op": "end_loan", "loan": "m1"},
                {"op": "rebind", "slot": "buf"},
            ]
        )
        res = verify_ownership_and_aliases(doc)
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["checked_ops"], 7)

    def test_rejects_mut_shared_and_mut_mut_alias_overlap(self) -> None:
        doc_ms = _ir(
            [
                {"op": "borrow", "loan": "s1", "slot": "buf", "kind": "shared", "region": "inner"},
                {"op": "borrow", "loan": "m1", "slot": "buf", "kind": "mut", "region": "inner"},
            ]
        )
        res_ms = verify_ownership_and_aliases(doc_ms)
        self.assertFalse(res_ms["ok"])
        self.assertEqual(res_ms["errors"][0]["code"], "alias_overlap")

        doc_mm = _ir(
            [
                {"op": "borrow", "loan": "m1", "slot": "buf", "kind": "mut", "region": "inner"},
                {"op": "borrow", "loan": "m2", "slot": "buf", "kind": "mut", "region": "inner"},
            ]
        )
        res_mm = verify_ownership_and_aliases(doc_mm)
        self.assertFalse(res_mm["ok"])
        self.assertEqual(res_mm["errors"][0]["code"], "alias_overlap")

    def test_rejects_inline_slot_rebind_while_loaned_and_write_while_loaned(self) -> None:
        doc = _ir(
            [
                {"op": "borrow", "loan": "l1", "slot": "local_slot", "kind": "shared", "region": "inner"},
                {"op": "rebind", "slot": "local_slot"},
                {"op": "use", "slot": "local_slot", "write": True},
            ]
        )
        res = verify_ownership_and_aliases(doc)
        self.assertFalse(res["ok"])
        codes = [e["code"] for e in res["errors"]]
        self.assertIn("rebind_while_loaned", codes)
        self.assertIn("write_while_loaned", codes)

    def test_rejects_escaping_ref_and_dangling_loan_on_region_exit(self) -> None:
        doc_escape = _ir(
            [
                {"op": "borrow", "loan": "l1", "slot": "local_slot", "kind": "shared", "region": "inner"},
                {"op": "return_ref", "loan": "l1", "return_region": "fn_root"},
                {"op": "store_ref", "loan": "l1", "target_region": "fn_root"},
            ]
        )
        res_escape = verify_ownership_and_aliases(doc_escape)
        self.assertFalse(res_escape["ok"])
        self.assertEqual([e["code"] for e in res_escape["errors"]], ["escaping_ref", "escaping_ref"])

        doc_dangle = _ir(
            [
                {"op": "borrow", "loan": "l1", "slot": "local_slot", "kind": "shared", "region": "fn_root"},
                {"op": "exit_region", "region": "inner"},
            ]
        )
        res_dangle = verify_ownership_and_aliases(doc_dangle)
        self.assertFalse(res_dangle["ok"])
        self.assertEqual(res_dangle["errors"][0]["code"], "dangling_loan")

    def test_rejects_use_after_move_and_double_move(self) -> None:
        doc = _ir(
            [
                {"op": "move", "slot": "buf"},
                {"op": "use", "slot": "buf"},
                {"op": "move", "slot": "buf"},
            ]
        )
        res = verify_ownership_and_aliases(doc)
        self.assertFalse(res["ok"])
        self.assertEqual([e["code"] for e in res["errors"]], ["use_after_move", "double_move"])

    def test_rejects_newline_smuggled_identifier(self) -> None:
        doc = _ir([])
        doc["module"] = "own_test_mod\n"
        with self.assertRaises(ValueError):
            verify_ownership_and_aliases(doc)

    def test_crypto_production_gate(self) -> None:
        ok_prod = check_crypto_production_gate(
            {"backend": "crypto.awslc", "verify_tls": True, "audit_receipt_sha256": "a" * 64},
            profile="production",
        )
        self.assertTrue(ok_prod["production_eligible"])

        ok_ext = check_crypto_production_gate(
            {"backend": "external_tls_termination", "verify_tls": True},
            profile="enterprise",
        )
        self.assertTrue(ok_ext["production_eligible"])

        for bad in ("pure_blood", "std.crypto", "pkg/crypto/aes_gcm", "pkg/tls/pure", "mystery_crypto"):
            with self.assertRaises(ValueError):
                check_crypto_production_gate({"backend": bad, "verify_tls": True}, profile="production")

        with self.assertRaises(ValueError):
            check_crypto_production_gate({"backend": "crypto.awslc", "verify_tls": False}, profile="dev")

        with self.assertRaises(ValueError):
            check_crypto_production_gate(
                {"backend": "std.crypto", "default_enabled": True},
                profile="dev",
            )

        dev_ok = check_crypto_production_gate({"backend": "std.crypto", "default_enabled": False}, profile="dev")
        self.assertFalse(dev_ok["production_eligible"])
        self.assertTrue(dev_ok["warnings"])


if __name__ == "__main__":
    unittest.main()
