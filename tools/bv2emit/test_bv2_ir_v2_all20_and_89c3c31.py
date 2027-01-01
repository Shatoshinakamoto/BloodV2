#!/usr/bin/env python3
"""Tests for BV2-IR v2 20-target expansion (NXH-OSS-03) and upstream sync c90b6a8875f0->89c3c313f967.

Covers:
  - All 20 canonical `BV2-IR` targets matching `bv2emit.LANGS` (+ `js` alias)
  - `@generated sha256:<hex>` drift-guard stamping (`adapter_stamp.verify_adapter_stamp`)
  - Live host compile/validate/run matrix across every compiler/tool available on PATH
  - `#14671` (`8cc3dcf`): zero-field unit structs (`struct Empty {}`) across all 20 targets,
    with dummy `uint8_t _unit;` in C/C++ (tested live under `-std=c17 -Wpedantic -Werror`!)
  - `#14678` (`0059213`): UTF-8 BOM stripping & corrupt/NUL binary header refusal in
    `parse_bv2_ir_v2_bytes` / `validate_bv2_ir_v2`
  - `#14566` (`e4625fd`): infeasible switch/match edge pruning on statically known inline enum tag
  - `#14529` (`eee2212`): clean trap-latch retirement before `unreachable` + clean block termination
    in `wasm32` / `wasm_wat` (`wat`) emission
  - `#14664` (`c6a8054`): deterministic SHA-256 `blob_id` pack/verify helpers failing closed on
    1-byte payload corruption
"""
from __future__ import annotations

import base64
import copy
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import adapter_stamp  # noqa: E402
import bv2_ir_v2  # noqa: E402
import bv2emit  # noqa: E402


def _doc_with_unit_struct(*, as_primary: bool = False) -> dict:
    doc = copy.deepcopy(bv2_ir_v2.sample_bv2_ir_v2_module())
    unit = {"name": "empty", "fields": [], "init": {}}
    if as_primary:
        doc["structs"].insert(0, unit)
    else:
        doc["structs"].append(unit)
    return doc


def _doc_with_extra_enum_variants() -> dict:
    doc = copy.deepcopy(bv2_ir_v2.sample_bv2_ir_v2_module())
    doc["enums"][0]["variants"].append({"name": "phantom_dead", "tag": 2, "payload_type": "i64"})
    return doc


def _wat_paren_balance_ok(src: str) -> bool:
    depth = 0
    in_str = False
    escape = False
    for line in src.splitlines():
        i = 0
        while i < len(line):
            ch = line[i]
            if not in_str and ch == ";" and i + 1 < len(line) and line[i + 1] == ";":
                break
            if in_str:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth < 0:
                        return False
            i += 1
    return depth == 0 and not in_str


class TestBv2IrV2All20AndUpstream89c3c31(unittest.TestCase):
    def test_20_canonical_targets_and_generated_stamps(self) -> None:
        self.assertEqual(len(bv2_ir_v2.TARGETS), 20)
        self.assertEqual(set(bv2_ir_v2.TARGETS), set(bv2emit.LANGS))
        self.assertEqual(bv2_ir_v2.TARGETS, bv2emit.LANGS)
        self.assertIn("js", bv2_ir_v2.ALL_TARGETS)

        doc = bv2_ir_v2.sample_bv2_ir_v2_module()
        for tgt in bv2_ir_v2.ALL_TARGETS:
            code = bv2_ir_v2.emit_bv2_ir_v2(doc, tgt)
            self.assertGreater(len(code), 200, tgt)
            stamp = adapter_stamp.verify_adapter_stamp(code, doc)
            self.assertTrue(stamp["ok"], f"{tgt}: {stamp}")
            if tgt == "glsl":
                self.assertTrue(code.startswith("#version 450\n"), tgt)
            elif tgt == "sh":
                self.assertTrue(code.startswith("#!/bin/sh\n"), tgt)

        # Reject unknown target and invalid java_class_name
        with self.assertRaises(ValueError):
            bv2_ir_v2.emit_bv2_ir_v2(doc, "cobol")
        with self.assertRaises(ValueError):
            bv2_ir_v2.emit_bv2_ir_v2(doc, "java", java_class_name="Bad;Class")

    def test_14671_zero_field_unit_structs_all_20_targets(self) -> None:
        # Both secondary unit struct and primary unit struct must validate & emit cleanly.
        for as_primary in (False, True):
            doc = _doc_with_unit_struct(as_primary=as_primary)
            bv2_ir_v2.validate_bv2_ir_v2(doc)
            res = bv2_ir_v2.eval_bv2_ir_v2(doc)
            self.assertEqual(res["struct"], 0 if as_primary else 42)
            for tgt in bv2_ir_v2.ALL_TARGETS:
                code = bv2_ir_v2.emit_bv2_ir_v2(doc, tgt)
                self.assertTrue(adapter_stamp.verify_adapter_stamp(code, doc)["ok"], tgt)
                if tgt in ("c", "c_freestanding", "cpp"):
                    self.assertIn("uint8_t _unit", code, tgt)
                elif tgt == "wgsl":
                    self.assertIn("_unit: u32", code, tgt)
                elif tgt == "glsl":
                    self.assertIn("uint _unit;", code, tgt)

        # Non-empty init on unit struct must fail closed.
        bad = _doc_with_unit_struct(as_primary=True)
        bad["structs"][0]["init"] = {"ghost": 1}
        with self.assertRaisesRegex(ValueError, "14671"):
            bv2_ir_v2.validate_bv2_ir_v2(bad)

        # Live compile check with dummy uint8_t _unit; under strict -Wpedantic -Werror.
        doc_u = _doc_with_unit_struct(as_primary=False)
        expected_line = bv2_ir_v2.format_canonical_output(bv2_ir_v2.eval_bv2_ir_v2(doc_u))
        exe_ext = ".exe" if os.name == "nt" else ""
        with tempfile.TemporaryDirectory(prefix="bv2_14671_") as tmp:
            tdir = Path(tmp)
            for cc in ("clang", "gcc"):
                exe = shutil.which(cc)
                if not exe:
                    continue
                c_f = tdir / f"unit_{cc}.c"
                bin_f = tdir / f"unit_{cc}{exe_ext}"
                c_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc_u, "c"), encoding="utf-8", newline="\n")
                cr = subprocess.run(
                    [exe, "-std=c17", "-Wall", "-Wextra", "-Wpedantic", "-Werror", str(c_f), "-o", str(bin_f)],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                self.assertEqual(cr.returncode, 0, f"{cc}: {cr.stderr}")
                rr = subprocess.run([str(bin_f)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected_line, cc)

                cf_f = tdir / f"unit_fs_{cc}.c"
                cf_o = tdir / f"unit_fs_{cc}.o"
                cf_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc_u, "c_freestanding"), encoding="utf-8", newline="\n")
                fr = subprocess.run(
                    [exe, "-std=c17", "-ffreestanding", "-nostdlib", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-c", str(cf_f), "-o", str(cf_o)],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                self.assertEqual(fr.returncode, 0, f"c_freestanding/{cc}: {fr.stderr}")

            for cxx in ("clang++", "g++"):
                exe = shutil.which(cxx)
                if not exe:
                    continue
                cpp_f = tdir / f"unit_{cxx}.cpp"
                bin_f = tdir / f"unit_{cxx}{exe_ext}"
                cpp_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc_u, "cpp"), encoding="utf-8", newline="\n")
                cr = subprocess.run(
                    [exe, "-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", str(cpp_f), "-o", str(bin_f)],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                self.assertEqual(cr.returncode, 0, f"{cxx}: {cr.stderr}")
                rr = subprocess.run([str(bin_f)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected_line, cxx)

    def test_14678_bom_stripping_and_binary_header_refusal(self) -> None:
        doc = bv2_ir_v2.sample_bv2_ir_v2_module()
        raw_json = json.dumps(doc).encode("utf-8")

        # Valid UTF-8 BOM bytes & str stripped cleanly
        parsed_bom = bv2_ir_v2.parse_bv2_ir_v2_bytes(bv2_ir_v2.UTF8_BOM_BYTES + raw_json)
        self.assertEqual(parsed_bom["module"], doc["module"])
        bv2_ir_v2.validate_bv2_ir_v2(bv2_ir_v2.UTF8_BOM_BYTES + raw_json)
        bv2_ir_v2.validate_bv2_ir_v2(bv2_ir_v2.UTF8_BOM_STR + raw_json.decode("utf-8"))

        # Schema with leading \ufeff accepted after stripping
        bom_schema = copy.deepcopy(doc)
        bom_schema["schema"] = "\ufeff" + doc["schema"]
        bv2_ir_v2.validate_bv2_ir_v2(bom_schema)

        # Refuse corrupt/NUL/binary headers & double BOM & invalid UTF-8 & non-finite JSON
        bad_payloads = [
            b"",
            bv2_ir_v2.UTF8_BOM_BYTES,
            bv2_ir_v2.UTF8_BOM_BYTES * 2 + raw_json,
            b"\x00" + raw_json,
            raw_json[:10] + b"\x00" + raw_json[10:],
            b"\x7fELF\x02\x01\x01\x00" + raw_json,
            b"MZ\x90\x00" + raw_json,
            b"\x89PNG\r\n\x1a\n" + raw_json,
            b"%PDF-1.7\n" + raw_json,
            b"PK\x03\x04" + raw_json,
            b"\x00asm\x01\x00\x00\x00",
            b"\xff\xfe" + raw_json,
            b"\xfe\xff" + raw_json,
            b"\x00\x00\xfe\xff" + raw_json,
            b"\xff\xfe\x00\x00" + raw_json,
            bv2_ir_v2.UTF8_BOM_BYTES + b"\x00asm\x01\x00\x00\x00",
            b"\xc3\x28",  # invalid UTF-8
            raw_json.replace(b"1.5", b"NaN"),
            raw_json.replace(b"1.5", b"Infinity"),
        ]
        for idx, payload in enumerate(bad_payloads):
            with self.subTest(payload_idx=idx):
                with self.assertRaises(ValueError):
                    bv2_ir_v2.parse_bv2_ir_v2_bytes(payload)
                with self.assertRaises(ValueError):
                    bv2_ir_v2.validate_bv2_ir_v2(payload)

        # Dict containing corrupt binary header in schema/module must fail closed
        for bad_hdr in ("\x7fELFbad", "MZbad", "\x00bad", "\ufeff\ufeffbloodv2.ir.v2.rich"):
            bad_doc = copy.deepcopy(doc)
            bad_doc["schema"] = bad_hdr
            with self.assertRaises(ValueError, msg=repr(bad_hdr)):
                bv2_ir_v2.validate_bv2_ir_v2(bad_doc)

    def test_14566_static_enum_edge_pruning(self) -> None:
        doc = _doc_with_extra_enum_variants()
        edges = bv2_ir_v2.resolve_static_enum_edges(doc["enums"][0])
        self.assertEqual(edges["active_variant"]["name"], "value")
        self.assertEqual(edges["pruned_edges"], ["idle", "phantom_dead"])

        for tgt in bv2_ir_v2.ALL_TARGETS:
            code = bv2_ir_v2.emit_bv2_ir_v2(doc, tgt)
            self.assertIn("#14566 pruned infeasible", code, tgt)
            self.assertIn("idle", code, tgt)
            self.assertIn("phantom_dead", code, tgt)
            # No dead switch/match branch emitted for pruned variants.
            self.assertNotIn("case EVT_IDLE:", code, tgt)
            self.assertNotIn("case EVT_PHANTOM_DEAD:", code, tgt)
            self.assertNotIn("case EventTag::Idle:", code, tgt)
            self.assertNotIn("case EventTag::PhantomDead:", code, tgt)
            self.assertNotIn("case EventIdle:", code, tgt)
            self.assertNotIn("case EventPhantomDead:", code, tgt)
            self.assertNotIn("Event::Idle =>", code, tgt)
            self.assertNotIn("Event::PhantomDead =>", code, tgt)
            self.assertNotIn('case "idle":', code, tgt)
            self.assertNotIn('case "phantom_dead":', code, tgt)
            self.assertNotIn("EventTag.Idle =>", code, tgt)
            self.assertNotIn("EventTag.PhantomDead =>", code, tgt)
            self.assertNotIn("case IDLE ->", code, tgt)
            self.assertNotIn("case PHANTOM_DEAD ->", code, tgt)
            self.assertNotIn("i32 0, label %sw_", code, tgt)
            self.assertNotIn("i32 2, label %sw_", code, tgt)

        # Unit enum variant as active sample_variant evaluates to 0 cleanly.
        doc_idle = copy.deepcopy(doc)
        doc_idle["enums"][0]["sample_variant"] = "idle"
        doc_idle["enums"][0]["sample_payload"] = 0
        self.assertEqual(bv2_ir_v2.eval_bv2_ir_v2(doc_idle)["enum"], 0)
        py_idle = bv2_ir_v2.emit_bv2_ir_v2(doc_idle, "python")
        self.assertIn("pruned infeasible match edge(s): value, phantom_dead", py_idle)

    def test_14529_wat_trap_latch_clean_retirement(self) -> None:
        doc = _doc_with_unit_struct(as_primary=False)
        wat = bv2_ir_v2.emit_bv2_ir_v2(doc, "wat")
        self.assertTrue(_wat_paren_balance_ok(wat), "WAT S-expressions must be balanced")
        expected_trap = bv2_ir_v2.emit_wat_abort_trap("$trap_latch", "$bv2_abort_blk")
        self.assertIn(expected_trap, wat)
        # Latch must be retired to 0 immediately before (unreachable) with clean block close.
        self.assertRegex(
            wat,
            re.compile(
                r"\(local\.set \$trap_latch \(i32\.const 0\)\)\s*\(unreachable\)\)\)\)",
            ),
        )
        # No trailing instruction directly after (unreachable) before closing parens (3 outer + 1 self).
        for m in re.finditer(r"\(unreachable(\){1,8})", wat):
            tail = m.group(1)
            self.assertEqual(tail, "))))", f"unclean post-unreachable tail: {tail!r}")

        with self.assertRaises(ValueError):
            bv2_ir_v2.emit_wat_abort_trap("bad_latch")
        with self.assertRaises(ValueError):
            bv2_ir_v2.emit_wat_abort_trap("$trap_latch", "$bad;block")

    def test_14664_content_addressed_bundle_pack_verify_and_corruption(self) -> None:
        doc_a = _doc_with_unit_struct(as_primary=False)
        # Reordered keys must yield byte-for-byte identical bundle & blob_id.
        doc_b = {k: doc_a[k] for k in reversed(list(doc_a.keys()))}
        b_a = bv2_ir_v2.pack_bv2_ir_v2_bundle(doc_a)
        b_b = bv2_ir_v2.pack_bv2_ir_v2_bundle(doc_b)
        self.assertEqual(b_a, b_b)
        self.assertEqual(b_a["schema"], bv2_ir_v2.BUNDLE_SCHEMA)
        self.assertRegex(b_a["blob_id"], r"^sha256:[0-9a-f]{64}\Z")

        # Unpack from dict, JSON str, and BOM-prefixed bytes
        self.assertEqual(bv2_ir_v2.unpack_bv2_ir_v2_bundle(b_a), doc_a)
        b_json = json.dumps(b_a)
        self.assertEqual(bv2_ir_v2.unpack_bv2_ir_v2_bundle(b_json), doc_a)
        self.assertEqual(
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(bv2_ir_v2.UTF8_BOM_BYTES + b_json.encode("utf-8")),
            doc_a,
        )

        # 1-byte flip in decoded payload bytes (re-encoded) MUST fail closed
        raw_payload = bytearray(base64.b64decode(b_a["payload_b64"].encode("ascii"), validate=True))
        raw_payload[len(raw_payload) // 2] ^= 0x01
        bad_reencoded = dict(b_a)
        bad_reencoded["payload_b64"] = base64.b64encode(bytes(raw_payload)).decode("ascii")
        with self.assertRaisesRegex(ValueError, "14664"):
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(bad_reencoded)

        # 1-char flip in blob_id MUST fail closed
        bad_id = dict(b_a)
        last_hex = bad_id["blob_id"][-1]
        bad_id["blob_id"] = bad_id["blob_id"][:-1] + ("0" if last_hex != "0" else "1")
        with self.assertRaisesRegex(ValueError, "14664"):
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(bad_id)

        # 1-byte change in size_bytes MUST fail closed
        bad_sz = dict(b_a)
        bad_sz["size_bytes"] += 1
        with self.assertRaisesRegex(ValueError, "14664"):
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(bad_sz)

        # 1-byte flip in base64 text MUST fail closed
        b64_chars = list(b_a["payload_b64"])
        b64_chars[0] = "A" if b64_chars[0] != "A" else "B"
        bad_b64 = dict(b_a)
        bad_b64["payload_b64"] = "".join(b64_chars)
        with self.assertRaises(ValueError):
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(bad_b64)

        # Non-canonical payload JSON with matching blob_id MUST still fail closed
        non_canon = json.dumps(doc_a, indent=2).encode("utf-8")
        import hashlib

        bad_canon = {
            "schema": bv2_ir_v2.BUNDLE_SCHEMA,
            "blob_id": "sha256:" + hashlib.sha256(non_canon).hexdigest(),
            "size_bytes": len(non_canon),
            "payload_b64": base64.b64encode(non_canon).decode("ascii"),
        }
        with self.assertRaisesRegex(ValueError, "canonical"):
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(bad_canon)

    def test_live_host_matrix_all_available_of_20_targets(self) -> None:
        doc = _doc_with_unit_struct(as_primary=False)
        expected = bv2_ir_v2.format_canonical_output(bv2_ir_v2.eval_bv2_ir_v2(doc))
        exe_ext = ".exe" if os.name == "nt" else ""
        status: dict[str, str] = {}

        with tempfile.TemporaryDirectory(prefix="bv2_all20_") as tmp:
            tdir = Path(tmp)

            # 1. python
            py_f = tdir / "prog.py"
            py_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "python"), encoding="utf-8", newline="\n")
            env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
            pr = subprocess.run([sys.executable, str(py_f)], capture_output=True, text=True, encoding="utf-8", env=env, timeout=15, check=False)
            self.assertEqual(pr.returncode, 0, pr.stderr)
            self.assertEqual(pr.stdout.strip(), expected)
            status["python"] = "verified"

            # 2. rust + 3. rust_nostd
            rustc = shutil.which("rustc")
            if rustc:
                rs_f = tdir / "prog.rs"
                rs_bin = tdir / f"prog_rs{exe_ext}"
                rs_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "rust"), encoding="utf-8", newline="\n")
                cr = subprocess.run([rustc, "--edition=2024", "-D", "warnings", str(rs_f), "-o", str(rs_bin)], capture_output=True, text=True, timeout=45, check=False)
                self.assertEqual(cr.returncode, 0, cr.stderr)
                rr = subprocess.run([str(rs_bin)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected)
                status["rust"] = "verified"

                rsn_f = tdir / "prog_nostd.rs"
                rsn_m = tdir / "libprog_nostd.rmeta"
                rsn_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "rust_nostd"), encoding="utf-8", newline="\n")
                nr = subprocess.run([rustc, "--edition=2024", "--crate-type=lib", "--emit=metadata", "-D", "warnings", str(rsn_f), "-o", str(rsn_m)], capture_output=True, text=True, timeout=45, check=False)
                self.assertEqual(nr.returncode, 0, nr.stderr)
                self.assertTrue(rsn_m.exists())
                status["rust_nostd"] = "verified"
            else:
                status["rust"] = "absent"
                status["rust_nostd"] = "absent"

            # 4. c + 5. c_freestanding
            cc = shutil.which("clang") or shutil.which("gcc")
            if cc:
                c_f = tdir / "prog.c"
                c_bin = tdir / f"prog_c{exe_ext}"
                c_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "c"), encoding="utf-8", newline="\n")
                cr = subprocess.run([cc, "-std=c17", "-Wall", "-Wextra", "-Wpedantic", "-Werror", str(c_f), "-o", str(c_bin)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(cr.returncode, 0, cr.stderr)
                rr = subprocess.run([str(c_bin)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected)
                status["c"] = "verified"

                cf_f = tdir / "prog_fs.c"
                cf_o = tdir / "prog_fs.o"
                cf_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "c_freestanding"), encoding="utf-8", newline="\n")
                fr = subprocess.run([cc, "-std=c17", "-ffreestanding", "-nostdlib", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-c", str(cf_f), "-o", str(cf_o)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(fr.returncode, 0, fr.stderr)
                self.assertTrue(cf_o.exists() and cf_o.stat().st_size > 0)
                status["c_freestanding"] = "verified"
            else:
                status["c"] = "absent"
                status["c_freestanding"] = "absent"

            # 6. cpp
            cxx = shutil.which("clang++") or shutil.which("g++")
            if cxx:
                cpp_f = tdir / "prog.cpp"
                cpp_bin = tdir / f"prog_cpp{exe_ext}"
                cpp_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "cpp"), encoding="utf-8", newline="\n")
                cr = subprocess.run([cxx, "-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", str(cpp_f), "-o", str(cpp_bin)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(cr.returncode, 0, cr.stderr)
                rr = subprocess.run([str(cpp_bin)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected)
                status["cpp"] = "verified"
            else:
                status["cpp"] = "absent"

            # 7. go
            go = shutil.which("go")
            if go:
                go_f = tdir / "prog.go"
                go_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "go"), encoding="utf-8", newline="\n")
                rr = subprocess.run([go, "run", str(go_f)], capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected)
                status["go"] = "verified"
            else:
                status["go"] = "absent"

            # 8. ts (+ js alias)
            node = shutil.which("node")
            if node:
                ts_f = tdir / "prog.ts"
                ts_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "ts"), encoding="utf-8", newline="\n")
                rr = subprocess.run([node, str(ts_f)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected)
                status["ts"] = "verified"
            else:
                status["ts"] = "absent"

            # 9. java
            javac = shutil.which("javac")
            java = shutil.which("java")
            if javac and java:
                jf = tdir / "Bv2IrV2Prog.java"
                jf.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "java"), encoding="utf-8", newline="\n")
                cr = subprocess.run([javac, "-encoding", "UTF-8", str(jf)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(cr.returncode, 0, cr.stderr)
                rr = subprocess.run([java, "-cp", str(tdir), "Bv2IrV2Prog"], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected)
                status["java"] = "verified"
            else:
                status["java"] = "absent"

            # 10. csharp
            dotnet = shutil.which("dotnet")
            if dotnet:
                cproj = tdir / "cs_all20"
                cproj.mkdir()
                (cproj / "cs_all20.csproj").write_text(
                    '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
                    '<TargetFramework>net10.0</TargetFramework><ImplicitUsings>disable</ImplicitUsings></PropertyGroup></Project>\n',
                    encoding="utf-8",
                )
                (cproj / "Program.cs").write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "csharp"), encoding="utf-8", newline="\n")
                rr = subprocess.run([dotnet, "run", "--project", str(cproj), "-nologo"], capture_output=True, text=True, encoding="utf-8", timeout=90, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr + rr.stdout)
                self.assertEqual(rr.stdout.strip().splitlines()[-1], expected)
                status["csharp"] = "verified"
            else:
                status["csharp"] = "absent"

            # 11. sql (Python stdlib sqlite3)
            con = sqlite3.connect(":memory:")
            try:
                sql_src = bv2_ir_v2.emit_bv2_ir_v2(doc, "sql")
                row = con.execute(sql_src).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row[0], expected)
                status["sql"] = "verified"
            finally:
                con.close()

            # 12. powershell (pwsh or powershell.exe)
            ps_shells = [s for s in (shutil.which("pwsh"), shutil.which("powershell")) if s]
            if ps_shells:
                ps_f = tdir / "prog.ps1"
                ps_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "powershell"), encoding="utf-8", newline="\n")
                for ps_exe in ps_shells:
                    rr = subprocess.run(
                        [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(ps_f)],
                        capture_output=True, text=True, encoding="utf-8", timeout=20, check=False,
                    )
                    self.assertEqual(rr.returncode, 0, f"{ps_exe}: {rr.stderr}")
                    self.assertEqual(rr.stdout.strip(), expected, ps_exe)
                status["powershell"] = "verified"
            else:
                status["powershell"] = "absent"

            # 13. glsl (glslangValidator + spirv-val)
            glslang = shutil.which("glslangValidator")
            if glslang:
                comp_f = tdir / "prog.comp"
                spv_f = tdir / "prog.spv"
                comp_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "glsl"), encoding="utf-8", newline="\n")
                gr = subprocess.run([glslang, "-V", str(comp_f), "-o", str(spv_f)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(gr.returncode, 0, gr.stdout + gr.stderr)
                self.assertTrue(spv_f.exists() and spv_f.stat().st_size > 0)
                spirv_val = shutil.which("spirv-val")
                if spirv_val:
                    vr = subprocess.run([spirv_val, str(spv_f)], capture_output=True, text=True, timeout=30, check=False)
                    self.assertEqual(vr.returncode, 0, vr.stdout + vr.stderr)
                status["glsl"] = "verified"
            else:
                status["glsl"] = "absent"

            # 14. llvm_ir (llvm-as)
            llvm_as = shutil.which("llvm-as")
            if llvm_as:
                ll_f = tdir / "prog.ll"
                bc_f = tdir / "prog.bc"
                ll_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "llvm_ir"), encoding="utf-8", newline="\n")
                lr = subprocess.run([llvm_as, str(ll_f), "-o", str(bc_f)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(lr.returncode, 0, lr.stderr)
                self.assertTrue(bc_f.exists() and bc_f.stat().st_size > 0)
                status["llvm_ir"] = "verified"
            else:
                status["llvm_ir"] = "absent"

            # 15. sh (PATH or MSYS2 fallback)
            sh_bin = shutil.which("sh") or (r"C:\msys64\usr\bin\sh.exe" if Path(r"C:\msys64\usr\bin\sh.exe").exists() else None)
            if sh_bin:
                sh_f = tdir / "prog.sh"
                sh_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "sh"), encoding="utf-8", newline="\n")
                nr = subprocess.run([sh_bin, "-n", str(sh_f)], capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(nr.returncode, 0, nr.stderr)
                rr = subprocess.run([sh_bin, str(sh_f)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected)
                status["sh"] = "verified"
            else:
                status["sh"] = "absent"

            # 16. awk (PATH or MSYS2 fallback)
            awk_bin = shutil.which("gawk") or shutil.which("awk") or (r"C:\msys64\usr\bin\gawk.exe" if Path(r"C:\msys64\usr\bin\gawk.exe").exists() else None)
            if awk_bin:
                awk_f = tdir / "prog.awk"
                awk_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "awk"), encoding="utf-8", newline="\n")
                rr = subprocess.run([awk_bin, "-f", str(awk_f)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected)
                status["awk"] = "verified"
            else:
                status["awk"] = "absent"

            # 17. x86_64_asm (GNU as --64)
            as_bin = shutil.which("as")
            if as_bin:
                s_f = tdir / "prog.s"
                o_f = tdir / "prog.o"
                s_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "x86_64_asm"), encoding="utf-8", newline="\n")
                ar = subprocess.run([as_bin, "--64", str(s_f), "-o", str(o_f)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(ar.returncode, 0, ar.stderr)
                self.assertTrue(o_f.exists() and o_f.stat().st_size > 0)
                status["x86_64_asm"] = "verified"
            else:
                status["x86_64_asm"] = "absent"

            # 18. zig / 19. wgsl / 20. wat (syntax/balanced checks when host validator absent)
            zig_bin = shutil.which("zig")
            if zig_bin:
                zf = tdir / "prog.zig"
                zf.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "zig"), encoding="utf-8", newline="\n")
                zr = subprocess.run([zig_bin, "ast-check", str(zf)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(zr.returncode, 0, zr.stderr)
                status["zig"] = "verified"
            else:
                status["zig"] = "syntax_only_absent_compiler"

            wgsl_src = bv2_ir_v2.emit_bv2_ir_v2(doc, "wgsl")
            self.assertIn("@compute @workgroup_size(1)", wgsl_src)
            status["wgsl"] = "syntax_only_absent_compiler"

            wat_src = bv2_ir_v2.emit_bv2_ir_v2(doc, "wat")
            self.assertTrue(_wat_paren_balance_ok(wat_src))
            status["wat"] = "syntax_only_absent_compiler"

        self.assertEqual(set(status.keys()), set(bv2_ir_v2.TARGETS))
        self.assertGreaterEqual(sum(1 for v in status.values() if v == "verified"), 1)


if __name__ == "__main__":
    unittest.main()
