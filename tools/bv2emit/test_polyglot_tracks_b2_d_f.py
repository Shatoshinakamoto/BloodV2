#!/usr/bin/env python3
"""Unit tests for Tracks B2/D/F, BV2-ENT-10 & BV2-ENT-18 (`polyglot_tracks_b2_d_f.py`)."""
from __future__ import annotations

import hashlib
import shutil
import unittest

from polyglot_tracks_b2_d_f import (
    EXTRA_TARGETS,
    decode_comp3,
    emit_extra_target,
    encode_comp3,
    extract_godoc_signatures,
    extract_rustdoc_json_symbols,
    probe_host_compilers,
)


def _sample_doc() -> dict:
    return {
        "schema": "bloodv2.ir.v1",
        "module": "tax_guard",
        "functions": [
            {
                "name": "compute_total",
                "needs": [],
                "fails": [],
                "params": [{"name": "price", "type": "i64"}, {"name": "qty", "type": "i64"}],
                "return_type": "i64",
                "requires": [
                    {"op": ">=", "left": {"kind": "var", "name": "price"}, "right": {"kind": "int", "value": 0}},
                    {"op": ">=", "left": {"kind": "var", "name": "qty"}, "right": {"kind": "int", "value": 1}},
                ],
                "body": {
                    "kind": "mul",
                    "left": {"kind": "var", "name": "price"},
                    "right": {"kind": "var", "name": "qty"},
                },
            }
        ],
        "entry": {"function": "compute_total", "args": [25, 4]},
    }


class PolyglotTracksTests(unittest.TestCase):
    def test_all_ten_emitters_deterministic_and_wgsl_active_guard(self) -> None:
        doc = _sample_doc()
        self.assertEqual(len(EXTRA_TARGETS), 10)
        for tgt in EXTRA_TARGETS:
            out1 = emit_extra_target(doc, tgt)
            out2 = emit_extra_target(doc, tgt)
            self.assertEqual(hashlib.sha256(out1.encode()).hexdigest(), hashlib.sha256(out2.encode()).hexdigest())
            self.assertTrue(out1.endswith("\n"))

        # BV2-ENT-10: WGSL requires guard must be executable, NOT commented out.
        wgsl = emit_extra_target(doc, "wgsl")
        self.assertNotIn("// requires:", wgsl)
        self.assertIn("if (!(", wgsl)
        self.assertIn("Bv2Outcome(0u, 0)", wgsl)

        # Track D ADTs & Track F fixed-decimal COMP-3.
        self.assertIn("type bv2_outcome = Bv2Ok of int64 | Bv2Err of int", emit_extra_target(doc, "ocaml"))
        self.assertIn("data Bv2Outcome = Bv2Ok Integer | Bv2Err Int", emit_extra_target(doc, "haskell"))
        self.assertIn("{:error, :requires_violated}", emit_extra_target(doc, "elixir"))
        self.assertIn("pure function compute_total", emit_extra_target(doc, "fortran90"))
        self.assertIn("COMP-3", emit_extra_target(doc, "cobol_comp3"))

        # Fail-closed on non-empty needs.
        bad = _sample_doc()
        bad["functions"][0]["needs"] = ["net.http"]
        with self.assertRaises(ValueError):
            emit_extra_target(bad, "zig")

    def test_cobol_comp3_roundtrip(self) -> None:
        for val in (0, 1, 12345, -987654321, 99999999999999999, -99999999999999999):
            packed = encode_comp3(val, total_digits=17)
            self.assertEqual(len(packed), 9)
            self.assertEqual(decode_comp3(packed), val)
        with self.assertRaises(ValueError):
            encode_comp3(10**18, total_digits=17)
        with self.assertRaises(ValueError):
            decode_comp3(bytes.fromhex("123A"))

    def test_host_compiler_probes_honest(self) -> None:
        res = probe_host_compilers(_sample_doc(), timeout_s=10.0)
        self.assertEqual(set(res.keys()), set(EXTRA_TARGETS))
        if shutil.which("clang++"):
            self.assertEqual(res["cpp17"]["status"], "verified", res["cpp17"])
            self.assertEqual(res["cpp23"]["status"], "verified", res["cpp23"])
        for missing_tool, tgt in (("zig", "zig"), ("naga", "wgsl"), ("wasm-validate", "wat")):
            if not shutil.which(missing_tool):
                self.assertEqual(res[tgt]["status"], "compiler_missing")

    def test_rustdoc_and_godoc_extractors(self) -> None:
        rustdoc_sample = {
            "index": {
                "1": {"name": "hash_frame", "visibility": "public", "inner": {"function": {}}},
                "2": {"name": "FrameHdr", "visibility": "public", "inner": {"struct": {}}},
                "3": {"name": "private_fn", "visibility": "crate", "inner": {"function": {}}},
            }
        }
        rdesc = extract_rustdoc_json_symbols(rustdoc_sample, "demo_rs", "0.3.0")
        self.assertEqual(rdesc["extraction_tier"], 1)
        self.assertEqual({s["name"] for s in rdesc["symbols"]}, {"hash_frame", "FrameHdr"})

        godoc_sample = (
            "package demo\n"
            "type Engine struct {\n    // hidden\n}\n"
            "func Open(path string) (*Engine, error)\n"
            "func (e *Engine) Close() error\n"
            "func helper() int\n"
            "const DefaultCap = 64\n"
        )
        gdesc = extract_godoc_signatures(godoc_sample, "example.com/demo", "1.4.2")
        self.assertEqual(gdesc["extraction_tier"], 1)
        self.assertEqual({s["name"] for s in gdesc["symbols"]}, {"Engine", "Open", "Close", "DefaultCap"})


if __name__ == "__main__":
    unittest.main()
