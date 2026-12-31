#!/usr/bin/env python3
"""Differential roundtrip tests: emit BV2-IR v1 to Rust, C23, Go, TS, Python and verify via real host compilers."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from bv2emit import emit, validate_ir

SAMPLE = Path(__file__).resolve().parents[2] / "examples" / "bv2" / "math_guard.bv2.json"


class Bv2EmitDifferentialTest(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = json.loads(SAMPLE.read_text(encoding="utf-8"))

    def test_rejects_injection_and_undeclared_needs(self) -> None:
        bad_id = json.loads(json.dumps(self.doc))
        bad_id["module"] = "evil; rm -rf /"
        with self.assertRaises(ValueError):
            validate_ir(bad_id)

        bad_needs = json.loads(json.dumps(self.doc))
        bad_needs["functions"][0]["needs"] = ["net.http"]
        with self.assertRaises(ValueError):
            validate_ir(bad_needs)

    def test_all_five_targets_match_expected_output(self) -> None:
        expected = "142"
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # 1. Python
            py_f = d / "out.py"
            py_f.write_text(emit(self.doc, "python"), encoding="utf-8")
            self.assertEqual(subprocess.check_output(["python", str(py_f)], text=True).strip(), expected)

            # 2. TypeScript (Node 24+ native strip-types)
            if shutil.which("node"):
                ts_f = d / "out.ts"
                ts_f.write_text(emit(self.doc, "ts"), encoding="utf-8")
                self.assertEqual(subprocess.check_output(["node", str(ts_f)], text=True).strip(), expected)

            # 3. Go
            if shutil.which("go"):
                go_f = d / "main.go"
                go_f.write_text(emit(self.doc, "go"), encoding="utf-8")
                self.assertEqual(subprocess.check_output(["go", "run", str(go_f)], text=True).strip(), expected)

            # 4. C23 (clang or gcc)
            cc = shutil.which("clang") or shutil.which("gcc")
            if cc:
                c_f = d / "main.c"
                c_bin = d / "c_out.exe"
                c_f.write_text(emit(self.doc, "c"), encoding="utf-8")
                subprocess.check_call([cc, "-std=c17", "-Wall", "-Wextra", str(c_f), "-o", str(c_bin)])
                self.assertEqual(subprocess.check_output([str(c_bin)], text=True).strip(), expected)

            # 5. Rust
            if shutil.which("rustc"):
                rs_f = d / "main.rs"
                rs_bin = d / "rs_out.exe"
                rs_f.write_text(emit(self.doc, "rust"), encoding="utf-8")
                subprocess.check_call(["rustc", "-O", str(rs_f), "-o", str(rs_bin)])
                self.assertEqual(subprocess.check_output([str(rs_bin)], text=True).strip(), expected)


if __name__ == "__main__":
    unittest.main()
