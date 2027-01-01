#!/usr/bin/env python3
"""Unit tests for BV2-ENT-09 (bv2ir_v2.py) with live host compiler parity."""
from __future__ import annotations

import ast
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from bv2ir_v2 import MAX_FOR_RANGE_ITERS, emit_v2, validate_ir_v2


def _sample_v2_doc(mode: str = "checked_trap", end: int = 10) -> dict:
    return {
        "schema": "bloodv2.ir.v2",
        "module": "sum_range_mod",
        "overflow_mode": mode,
        "structs": [{"name": "pair_t", "fields": [{"name": "a", "type": "i64"}, {"name": "b", "type": "bool"}]}],
        "functions": [
            {
                "name": "sum_range",
                "params": [],
                "return_type": "Result<i64, ErrCode>",
                "body": {"kind": "for_range", "start": 0, "end": end},
            }
        ],
    }


class TestBv2IrV2(unittest.TestCase):
    def test_v1_backwards_compat_and_bounds_guard(self) -> None:
        v1 = {"schema": "bloodv2.ir.v1", "module": "m1", "functions": [{"name": "f1", "body": {}}]}
        validate_ir_v2(v1)
        bad_loop = _sample_v2_doc(end=MAX_FOR_RANGE_ITERS + 1)
        with self.assertRaises(ValueError):
            validate_ir_v2(bad_loop)

    def test_multi_target_emit_and_host_compilers(self) -> None:
        doc = _sample_v2_doc("wrapping_twos_complement", end=10)
        py_src = emit_v2(doc, "python")
        ast.parse(py_src)

        with tempfile.TemporaryDirectory(prefix="bv2ir_v2_") as tmp:
            tmp_path = Path(tmp)
            if shutil.which("clang"):
                c_file = tmp_path / "mod.c"
                c_file.write_text(emit_v2(doc, "c"), encoding="utf-8", newline="\n")
                r = subprocess.run(["clang", "-std=c2x", "-Wall", "-Werror", "-fsyntax-only", str(c_file)], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 0, r.stderr)
            if shutil.which("rustc"):
                rs_file = tmp_path / "mod.rs"
                rs_file.write_text(emit_v2(doc, "rust"), encoding="utf-8", newline="\n")
                r = subprocess.run(["rustc", "--crate-type", "lib", "--emit=metadata", "-o", str(tmp_path / "mod.rmeta"), str(rs_file)], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 0, r.stderr)
            ts_src = emit_v2(doc, "ts")
            self.assertIn("export function sum_range", ts_src)
            go_src = emit_v2(doc, "go")
            self.assertIn("func sum_range()", go_src)


if __name__ == "__main__":
    unittest.main()
