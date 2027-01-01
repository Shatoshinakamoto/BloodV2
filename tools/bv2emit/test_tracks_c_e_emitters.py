#!/usr/bin/env python3
"""Unit tests for Track C & Track E pure emitters (`tracks_c_e_emitters.py`)."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from tracks_c_e_emitters import (
    TRACK_C_E_TARGETS,
    TRACK_C_TARGETS,
    TRACK_E_TARGETS,
    emit_track_c_e,
)


def _sample_doc() -> dict:
    return {
        "schema": "bloodv2.ir.v1",
        "module": "frame_math",
        "functions": [
            {
                "name": "scaled_delta",
                "needs": [],
                "fails": [],
                "params": [{"name": "lhs", "type": "i64"}, {"name": "rhs", "type": "i64"}],
                "return_type": "i64",
                "requires": [
                    {"op": ">=", "left": {"kind": "var", "name": "lhs"}, "right": {"kind": "int", "value": -10}},
                    {"op": "<=", "left": {"kind": "var", "name": "rhs"}, "right": {"kind": "int", "value": 1000}},
                ],
                "body": {
                    "kind": "mul",
                    "left": {"kind": "sub", "left": {"kind": "var", "name": "lhs"}, "right": {"kind": "var", "name": "rhs"}},
                    "right": {"kind": "int", "value": 3},
                },
            }
        ],
        "entry": {"function": "scaled_delta", "args": [20, 5]},
    }


def _zero_param_large_lit_doc() -> dict:
    return {
        "schema": "bloodv2.ir.v2",
        "module": "const_gate",
        "functions": [
            {
                "name": "big_val",
                "needs": [],
                "fails": [],
                "params": [],
                "return_type": "i64",
                "requires": [],
                "body": {"kind": "int", "value": -(1 << 40)},
            }
        ],
        "entry": {"function": "big_val", "args": []},
    }


class TracksCEEmittersTests(unittest.TestCase):
    def test_all_targets_deterministic_and_zero_subprocess_import(self) -> None:
        src_path = Path(__file__).with_name("tracks_c_e_emitters.py")
        src_text = src_path.read_text(encoding="utf-8")
        self.assertNotIn("import subprocess", src_text)
        self.assertNotIn("os.system", src_text)
        self.assertNotIn("shell=True", src_text)

        self.assertEqual(len(TRACK_C_TARGETS), 3)
        self.assertEqual(len(TRACK_E_TARGETS), 6)
        doc = _sample_doc()
        for tgt in TRACK_C_E_TARGETS:
            out1 = emit_track_c_e(doc, tgt)
            out2 = emit_track_c_e(doc, tgt)
            self.assertEqual(
                hashlib.sha256(out1.encode("utf-8")).hexdigest(),
                hashlib.sha256(out2.encode("utf-8")).hexdigest(),
                msg=f"non-deterministic output for {tgt}",
            )
            self.assertTrue(out1.endswith("\n"))

    def test_track_c_outputs(self) -> None:
        doc = _sample_doc()
        gd = emit_track_c_e(doc, "gdscript")
        self.assertIn("extends RefCounted", gd)
        self.assertIn("class_name Bv2FrameMath", gd)
        self.assertIn("static func scaled_delta(lhs: int, rhs: int) -> Bv2Outcome:", gd)
        self.assertIn("if not (lhs >= -10):", gd)

        ue = emit_track_c_e(doc, "ue5_cpp")
        self.assertIn("USTRUCT(BlueprintType)", ue)
        self.assertIn("UPROPERTY(BlueprintReadOnly", ue)
        self.assertIn("UCLASS()", ue)
        self.assertIn("UFUNCTION(BlueprintPure", ue)
        self.assertIn("class UBv2FrameMathLibrary : public UBlueprintFunctionLibrary", ue)

        bp_raw = emit_track_c_e(doc, "blueprint_ir_u39")
        bp = json.loads(bp_raw)
        self.assertEqual(bp["schema"], "bloodv2.blueprint-ir.u39.v1")
        self.assertTrue(bp["pure"])
        self.assertEqual(bp["needs"], [])
        self.assertEqual(len(bp["graph_sha256"]), 64)
        body_no_hash = {k: v for k, v in bp.items() if k != "graph_sha256"}
        expected_hash = hashlib.sha256(
            json.dumps(body_no_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(bp["graph_sha256"], expected_hash)
        # All edge endpoints must use uniform `<node_id>.<pin>` format.
        for edge in bp["edges"]:
            self.assertIn(".", edge["from"])
            self.assertIn(".", edge["to"])
        node_ops = {n["op"] for n in bp["nodes"]}
        self.assertTrue({"FunctionEntry", "CompareInt64", "SubInt64", "MulInt64", "ReturnOutcome"} <= node_ops)

    def test_track_e_hdl_and_large_literals(self) -> None:
        doc = _sample_doc()
        sv = emit_track_c_e(doc, "systemverilog")
        self.assertIn("always_comb begin", sv)
        self.assertIn("-64'sd10", sv)
        self.assertIn("bv2_ok     = 1'b0;", sv)
        self.assertIn("`default_nettype none", sv)

        v = emit_track_c_e(doc, "verilog")
        self.assertIn("always @(*) begin", v)
        self.assertIn("output reg signed [63:0] bv2_result", v)
        self.assertIn("-64'sd10", v)

        vhdl = emit_track_c_e(doc, "vhdl")
        self.assertIn("use ieee.numeric_std.all;", vhdl)
        self.assertIn("entity bv2_frame_math_scaled_delta is", vhdl)
        self.assertIn("resize(", vhdl)
        self.assertIn("to_signed(-10, 64)", vhdl)

        # Zero-param + >32-bit negative literal uses 64-bit hex in VHDL.
        big = _zero_param_large_lit_doc()
        vhdl_big = emit_track_c_e(big, "vhdl")
        self.assertIn('signed\'(x"FFFFFF0000000000")', vhdl_big)
        sv_big = emit_track_c_e(big, "systemverilog")
        self.assertIn("-64'sd1099511627776", sv_big)

    def test_track_e_asm_and_optional_x86_assemble(self) -> None:
        doc = _sample_doc()
        rv = emit_track_c_e(doc, "riscv64_asm")
        self.assertIn("isa=rv64i", rv)
        self.assertIn("ebreak", rv)
        self.assertIn("jalr x0, 0(ra)", rv)
        # Strict RV64I: multiply uses shift-and-add loop, never the M-extension `mul` mnemonic.
        for line in rv.splitlines():
            self.assertFalse(line.strip().startswith("mul "), msg=f"unexpected M-ext instruction: {line}")

        arm = emit_track_c_e(doc, "arm64_asm")
        self.assertIn("abi=aapcs64", arm)
        self.assertIn("brk #1", arm)
        self.assertIn("movz x9", arm)
        self.assertIn("movk x9", arm)

        x64 = emit_track_c_e(doc, "x86_64_asm")
        self.assertIn("abi=sysv64", x64)
        self.assertIn("ud2", x64)
        self.assertIn("imulq %r10, %rax", x64)

        as_exe = shutil.which("as")
        if as_exe:
            with tempfile.TemporaryDirectory(prefix="bv2_x64_") as tmp:
                s_path = Path(tmp) / "leaf.s"
                o_path = Path(tmp) / "leaf.o"
                s_path.write_text(x64, encoding="utf-8", newline="\n")
                proc = subprocess.run(
                    [as_exe, "--64", str(s_path), "-o", str(o_path)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                    shell=False,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                self.assertTrue(o_path.is_file() and o_path.stat().st_size > 0)

    def test_validation_and_bounds_fail_closed(self) -> None:
        # Non-empty needs rejected.
        bad_needs = _sample_doc()
        bad_needs["functions"][0]["needs"] = ["fs.write"]
        with self.assertRaises(ValueError):
            emit_track_c_e(bad_needs, "gdscript")

        # Unbounded / newline-smuggled identifier rejected (CWE-93).
        bad_ident = _sample_doc()
        bad_ident["module"] = "good\nevil"
        with self.assertRaises(ValueError):
            emit_track_c_e(bad_ident, "systemverilog")

        overlong = _sample_doc()
        overlong["module"] = "a" * 65
        with self.assertRaises(ValueError):
            emit_track_c_e(overlong, "ue5_cpp")

        # Reserved HDL keyword rejected.
        bad_kw = _sample_doc()
        bad_kw["functions"][0]["params"][0]["name"] = "module"
        with self.assertRaises(ValueError):
            emit_track_c_e(bad_kw, "verilog")

        # Register-ABI param count limit enforced.
        too_many_x64 = _sample_doc()
        too_many_x64["functions"][0]["params"] = [{"name": f"p{i}", "type": "i64"} for i in range(7)]
        too_many_x64["functions"][0]["requires"] = []
        too_many_x64["functions"][0]["body"] = {"kind": "var", "name": "p0"}
        too_many_x64["entry"]["args"] = [0] * 7
        with self.assertRaisesRegex(ValueError, "up to 6"):
            emit_track_c_e(too_many_x64, "x86_64_asm")

        # Boolean masquerading as integer literal rejected.
        bad_bool = _sample_doc()
        bad_bool["functions"][0]["body"] = {"kind": "int", "value": True}
        with self.assertRaises(ValueError):
            emit_track_c_e(bad_bool, "riscv64_asm")

        # Unknown target rejected.
        with self.assertRaises(ValueError):
            emit_track_c_e(_sample_doc(), "cobol")


if __name__ == "__main__":
    unittest.main()
