#!/usr/bin/env python3
"""Unit tests for Wave W9-A upstream `anomalyco/blood` sync (`c69647847651..a4de24694d83`).

Covers clean-room ports & already-solved invariant checks across `tools/bv2emit/`:
  - `#15343` (`46f4534d`): `bv2_ir_v2.is_llvm_bitcode` & `BINARY_MAGIC_HEADERS` rejection
    of raw (`42 43 C0 DE`) and wrapper (`DE C0 17 0B`) LLVM bitcode (including after BOM)
  - `#15280` (`ed1e82d5`): `bv2_ir_v2.MAX_CONST_DEPTH = 128`, iterative pre-parse
    `check_json_nesting_depth` in `parse_bv2_ir_v2_bytes` and `unpack_bv2_ir_v2_bundle`,
    and `slsa_provenance_v1._parse_json_bounded` pre-parse guard preventing `RecursionError`
  - `#15309` (`54c6c356`): already-solved temp-file cleanup in `workspace_setup.write_atomic`
  - `#14987` (`1f4d0dce`): already-solved `$trap_latch` retirement before WAT `(unreachable)`
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bv2_ir_v2  # noqa: E402
import slsa_provenance_v1  # noqa: E402
import workspace_setup  # noqa: E402


class TestUpstreamA4de246Sync(unittest.TestCase):
    def test_15343_refuse_llvm_bitcode_headers(self) -> None:
        raw_bc = b"BC\xc0\xde\x21\x0c\x00\x00"
        wrap_bc = b"\xde\xc0\x17\x0b\x00\x00\x00\x00"
        trunc_bc = b"BC\xc0"

        self.assertTrue(bv2_ir_v2.is_llvm_bitcode(raw_bc))
        self.assertTrue(bv2_ir_v2.is_llvm_bitcode(wrap_bc))
        self.assertTrue(bv2_ir_v2.is_llvm_bitcode(bytearray(raw_bc)))
        self.assertTrue(bv2_ir_v2.is_llvm_bitcode(memoryview(wrap_bc)))
        self.assertFalse(bv2_ir_v2.is_llvm_bitcode(trunc_bc))
        self.assertFalse(bv2_ir_v2.is_llvm_bitcode(b"{}"))
        with self.assertRaises(ValueError):
            bv2_ir_v2.is_llvm_bitcode("BC\xc0\xde")  # type: ignore[arg-type]

        for payload, label in (
            (raw_bc, "LLVM bitcode"),
            (wrap_bc, "LLVM bitcode wrapper"),
            (bv2_ir_v2.UTF8_BOM_BYTES + raw_bc, "LLVM bitcode"),
            (bv2_ir_v2.UTF8_BOM_BYTES + wrap_bc, "LLVM bitcode wrapper"),
        ):
            with self.assertRaisesRegex(ValueError, label):
                bv2_ir_v2.parse_bv2_ir_v2_bytes(payload)

        # Truncated 3-byte prefix fails closed as invalid UTF-8 / malformed payload, not bitcode.
        with self.assertRaisesRegex(ValueError, "invalid UTF-8"):
            bv2_ir_v2.parse_bv2_ir_v2_bytes(trunc_bc)

    def test_15280_json_nesting_depth_cap(self) -> None:
        self.assertEqual(bv2_ir_v2.MAX_CONST_DEPTH, 128)

        # Exact boundary: 128 accepted, 129 rejected.
        depth_128 = "[" * 128 + "]" * 128
        depth_129 = "[" * 129 + "]" * 129
        bv2_ir_v2.check_json_nesting_depth(depth_128)
        with self.assertRaisesRegex(ValueError, "MAX_CONST_DEPTH=128"):
            bv2_ir_v2.check_json_nesting_depth(depth_129)

        # Braces/brackets inside JSON strings (incl. escaped quotes & backslashes) do not count.
        tricky = '{"k": "' + ("[" * 200) + '\\"' + ("{" * 200) + '\\\\", "ok": 1}'
        bv2_ir_v2.check_json_nesting_depth(tricky, max_depth=1)

        # Unbalanced closing delimiter and invalid max_depth fail closed.
        with self.assertRaisesRegex(ValueError, "unbalanced"):
            bv2_ir_v2.check_json_nesting_depth("]}")
        for bad_depth in (0, -5, True):
            with self.assertRaises(ValueError):
                bv2_ir_v2.check_json_nesting_depth("{}", max_depth=bad_depth)  # type: ignore[arg-type]

        # parse_bv2_ir_v2_bytes and unpack_bv2_ir_v2_bundle raise ValueError (not RecursionError).
        deep_2000 = ('{"a":' * 2000 + "1" + "}" * 2000).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "MAX_CONST_DEPTH=128"):
            bv2_ir_v2.parse_bv2_ir_v2_bytes(deep_2000)
        with self.assertRaisesRegex(ValueError, "MAX_CONST_DEPTH=128"):
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(depth_129.encode("utf-8"))
        with self.assertRaisesRegex(ValueError, "MAX_CONST_DEPTH=128"):
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(depth_129)

        # slsa_provenance_v1._parse_json_bounded rejects 2000-deep JSON with ValueError (CWE-400).
        with self.assertRaisesRegex(ValueError, "CWE-400"):
            slsa_provenance_v1._parse_json_bounded(deep_2000)

        # Valid JSON at exact MAX_JSON_DEPTH (root=0 .. leaf=32) still parses cleanly.
        max_d = slsa_provenance_v1.MAX_JSON_DEPTH
        ok_nested = ('{"a":' * max_d + "1" + "}" * max_d).encode("utf-8")
        self.assertIsInstance(slsa_provenance_v1._parse_json_bounded(ok_nested), dict)
        over_nested = ('{"a":' * (max_d + 1) + "1" + "}" * (max_d + 1)).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "CWE-400"):
            slsa_provenance_v1._parse_json_bounded(over_nested)

    def test_15309_write_atomic_cleans_orphan_tmp_on_replace_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "memo.bin"
            with mock.patch.object(workspace_setup.os, "replace", side_effect=OSError("simulated rename failure")):
                with self.assertRaises(OSError):
                    workspace_setup.write_atomic(target, b"payload")
            self.assertEqual(list(root.iterdir()), [])
            self.assertFalse(target.exists())

    def test_14987_wat_emits_latch_retire_before_every_unreachable(self) -> None:
        wat = bv2_ir_v2.emit_bv2_ir_v2(bv2_ir_v2.sample_bv2_ir_v2_module(), "wat")
        lines = wat.splitlines()
        unreach_idxs = [i for i, line in enumerate(lines) if "(unreachable)" in line]
        self.assertGreaterEqual(len(unreach_idxs), 2)
        for idx in unreach_idxs:
            self.assertGreater(idx, 0)
            self.assertIn("(local.set $trap_latch (i32.const 0))", lines[idx - 1])


if __name__ == "__main__":
    unittest.main()
