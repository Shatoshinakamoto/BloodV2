#!/usr/bin/env python3
"""Unit tests for Wave N9 upstream `anomalyco/blood` sync (`01e26e9597d0..c69647847651`).

Covers clean-room port across `tools/bv2emit/`:
  - `#15252` (`286d010d`): cumulative constant initializer byte cap (`MAX_CONST_INIT_BYTES`)
    in `bv2_ir_v2.validate_bv2_ir_v2` and duplicate struct/field/function rejection in
    `bv2ir_v2.validate_ir_v2`
"""
from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bv2_ir_v2  # noqa: E402
import bv2ir_v2  # noqa: E402


class TestUpstreamC696478Sync(unittest.TestCase):
    def test_15252_bv2_ir_v2_cumulative_const_init_cap(self) -> None:
        chunk_len = bv2_ir_v2.MAX_STR_LEN
        cap = bv2_ir_v2.MAX_CONST_INIT_BYTES
        self.assertEqual(cap, bv2_ir_v2.MAX_IR_BYTES)
        full_chunks = cap // chunk_len
        self.assertEqual(full_chunks * chunk_len, cap)

        # Exactly at MAX_CONST_INIT_BYTES (using 255 full strings + 4095-byte string + 1-byte u8) passes.
        doc = copy.deepcopy(bv2_ir_v2.sample_bv2_ir_v2_module())
        doc["constants"] = [
            {"name": f"c_{i}", "type": "str", "value": "a" * chunk_len}
            for i in range(full_chunks - 1)
        ]
        doc["constants"].append({"name": "c_tail", "type": "str", "value": "b" * (chunk_len - 1)})
        doc["constants"].append({"name": "c_byte", "type": "u8", "value": 1})
        bv2_ir_v2.validate_bv2_ir_v2(doc)

        # Exceeding the cumulative budget by 1 byte fails closed with #15252 error.
        doc_over = copy.deepcopy(doc)
        doc_over["constants"].append({"name": "c_over", "type": "u8", "value": 2})
        with self.assertRaisesRegex(ValueError, "MAX_CONST_INIT_BYTES"):
            bv2_ir_v2.validate_bv2_ir_v2(doc_over)

        # Multi-byte UTF-8 counts encoded byte length, not code point count.
        doc_utf8 = copy.deepcopy(bv2_ir_v2.sample_bv2_ir_v2_module())
        doc_utf8["constants"] = [
            {"name": f"u_{i}", "type": "str", "value": "\u00e9" * (chunk_len // 2)}
            for i in range(full_chunks)
        ]
        bv2_ir_v2.validate_bv2_ir_v2(doc_utf8)
        doc_utf8["constants"].append({"name": "u_over", "type": "bool", "value": True})
        with self.assertRaisesRegex(ValueError, "MAX_CONST_INIT_BYTES"):
            bv2_ir_v2.validate_bv2_ir_v2(doc_utf8)

        # Duplicate struct name remains rejected in bv2_ir_v2.
        doc_dup_struct = copy.deepcopy(bv2_ir_v2.sample_bv2_ir_v2_module())
        doc_dup_struct["structs"].append(copy.deepcopy(doc_dup_struct["structs"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate struct name"):
            bv2_ir_v2.validate_bv2_ir_v2(doc_dup_struct)

    def test_15252_bv2ir_v2_rejects_duplicate_structs_fields_and_functions(self) -> None:
        base = {
            "schema": "bloodv2.ir.v2",
            "module": "dup_mod",
            "overflow_mode": "checked_trap",
            "structs": [
                {"name": "pair_t", "fields": [{"name": "a", "type": "i64"}, {"name": "b", "type": "bool"}]}
            ],
            "functions": [
                {"name": "f1", "params": [], "body": {"kind": "for_range", "start": 0, "end": 4}}
            ],
        }
        bv2ir_v2.validate_ir_v2(base)

        dup_struct = copy.deepcopy(base)
        dup_struct["structs"].append({"name": "pair_t", "fields": []})
        with self.assertRaisesRegex(ValueError, "duplicate struct name"):
            bv2ir_v2.validate_ir_v2(dup_struct)

        dup_field = copy.deepcopy(base)
        dup_field["structs"][0]["fields"].append({"name": "a", "type": "i64"})
        with self.assertRaisesRegex(ValueError, "duplicate struct field name"):
            bv2ir_v2.validate_ir_v2(dup_field)

        dup_fn = copy.deepcopy(base)
        dup_fn["functions"].append({"name": "f1", "params": [], "body": {}})
        with self.assertRaisesRegex(ValueError, "duplicate function name"):
            bv2ir_v2.validate_ir_v2(dup_fn)

        bad_struct_entry = copy.deepcopy(base)
        bad_struct_entry["structs"] = ["not_a_dict"]
        with self.assertRaisesRegex(ValueError, "struct entry must be an object"):
            bv2ir_v2.validate_ir_v2(bad_struct_entry)


if __name__ == "__main__":
    unittest.main()
