#!/usr/bin/env python3
"""Differential roundtrip tests: BV2-IR v1 + `.bv2` parser -> 8 live hosted + 2 freestanding OS compilers."""
from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

from bv2emit import emit, validate_ir
from bv2parse import ParseError, parse_bv2

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "bv2"
SAMPLE_JSON = EXAMPLES / "math_guard.bv2.json"
SAMPLE_KERNEL = EXAMPLES / "kernel_mmio_guard.bv2"


class Bv2EmitDifferentialTest(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = json.loads(SAMPLE_JSON.read_text(encoding="utf-8"))
        self.kernel_doc = parse_bv2(SAMPLE_KERNEL.read_text(encoding="utf-8"))

    def test_rejects_injection_and_undeclared_needs(self) -> None:
        bad_id = json.loads(json.dumps(self.doc))
        bad_id["module"] = "evil; rm -rf /"
        with self.assertRaises(ValueError):
            validate_ir(bad_id)

        bad_needs = json.loads(json.dumps(self.doc))
        bad_needs["functions"][0]["needs"] = ["net.http"]
        with self.assertRaises(ValueError):
            validate_ir(bad_needs)

        with self.assertRaises(ParseError):
            parse_bv2("module m; fn f(x: i64) -> i64 needs [net.http] { x } entry f(1);")

    def test_kernel_bv2_parser_and_syntax_targets(self) -> None:
        validate_ir(self.kernel_doc)
        self.assertEqual(self.kernel_doc["profile"], "freestanding_os")
        self.assertTrue(self.kernel_doc["os_meta"]["no_std"])
        self.assertEqual(self.kernel_doc["os_meta"]["mmio_regions"][0]["base"], 0x10000000)

        zig_src = emit(self.kernel_doc, "zig")
        self.assertIn("MMIO_UART0_BASE: usize = 0x10000000;", zig_src)
        wgsl_src = emit(self.kernel_doc, "wgsl")
        self.assertIn("fn uart_reg_offset(", wgsl_src)
        wat_src = emit(self.kernel_doc, "wat")
        self.assertIn('(func (export "uart_reg_offset")', wat_src)
        self.assertEqual(wat_src.count("("), wat_src.count(")"))

    def test_freestanding_os_targets_compile_on_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            cc = shutil.which("clang") or shutil.which("gcc")
            if cc:
                c_f = d / "kernel_mmio.c"
                o_f = d / "kernel_mmio.o"
                c_f.write_text(emit(self.kernel_doc, "c_freestanding"), encoding="utf-8")
                subprocess.check_call(
                    [cc, "-std=c17", "-ffreestanding", "-nostdlib", "-Wall", "-Wextra", "-c", str(c_f), "-o", str(o_f)]
                )
                self.assertTrue(o_f.exists())
            if shutil.which("rustc"):
                rs_f = d / "kernel_mmio.rs"
                rmeta = d / "libkernel_mmio.rmeta"
                rs_f.write_text(emit(self.kernel_doc, "rust_nostd"), encoding="utf-8")
                subprocess.check_call(
                    ["rustc", "--crate-type=lib", "--emit=metadata", str(rs_f), "-o", str(rmeta)]
                )
                self.assertTrue(rmeta.exists())

    def test_cpp_keyword_escaping_and_requires_guard(self) -> None:
        kw_doc = {
            "schema": "bloodv2.ir.v1",
            "module": "cpp_kw_guard",
            "functions": [
                {
                    "name": "mix_val",
                    "needs": [],
                    "fails": [],
                    "params": [
                        {"name": "class", "type": "i64"},
                        {"name": "concept", "type": "i64"},
                    ],
                    "return_type": "i64",
                    "requires": [
                        {"op": ">=", "left": {"kind": "var", "name": "concept"}, "right": {"kind": "int", "value": 0}},
                    ],
                    "body": {
                        "kind": "add",
                        "left": {"kind": "var", "name": "class"},
                        "right": {"kind": "var", "name": "concept"},
                    },
                }
            ],
            "entry": {"function": "mix_val", "args": [40, 2]},
        }
        cpp_src = emit(kw_doc, "cpp")
        self.assertIn("std::int64_t bv2_class, std::int64_t bv2_concept", cpp_src)
        self.assertIn('throw std::invalid_argument("requires violated");', cpp_src)
        cxx = shutil.which("clang++") or shutil.which("g++")
        if cxx:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                cpp_f = d / "kw.cpp"
                cpp_bin = d / "kw_out.exe"
                cpp_f.write_text(cpp_src, encoding="utf-8")
                subprocess.check_call(
                    [cxx, "-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", str(cpp_f), "-o", str(cpp_bin)]
                )
                self.assertEqual(subprocess.check_output([str(cpp_bin)], text=True).strip(), "42")

    def test_all_eight_hosted_targets_match_expected_output(self) -> None:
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

            # 4. C17 (clang or gcc)
            cc = shutil.which("clang") or shutil.which("gcc")
            if cc:
                c_f = d / "main.c"
                c_bin = d / "c_out.exe"
                c_f.write_text(emit(self.doc, "c"), encoding="utf-8")
                subprocess.check_call([cc, "-std=c17", "-Wall", "-Wextra", str(c_f), "-o", str(c_bin)])
                self.assertEqual(subprocess.check_output([str(c_bin)], text=True).strip(), expected)

            # 5. C++20 (clang++ or g++)
            cxx = shutil.which("clang++") or shutil.which("g++")
            if cxx:
                cpp_f = d / "main.cpp"
                cpp_bin = d / "cpp_out.exe"
                cpp_f.write_text(emit(self.doc, "cpp"), encoding="utf-8")
                subprocess.check_call(
                    [cxx, "-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", str(cpp_f), "-o", str(cpp_bin)]
                )
                self.assertEqual(subprocess.check_output([str(cpp_bin)], text=True).strip(), expected)

            # 6. Rust
            if shutil.which("rustc"):
                rs_f = d / "main.rs"
                rs_bin = d / "rs_out.exe"
                rs_f.write_text(emit(self.doc, "rust"), encoding="utf-8")
                subprocess.check_call(["rustc", "-O", str(rs_f), "-o", str(rs_bin)])
                self.assertEqual(subprocess.check_output([str(rs_bin)], text=True).strip(), expected)

            # 7. Java (javac + java)
            if shutil.which("javac") and shutil.which("java"):
                java_f = d / "MathGuard.java"
                java_f.write_text(emit(self.doc, "java"), encoding="utf-8")
                subprocess.check_call(["javac", str(java_f)])
                self.assertEqual(
                    subprocess.check_output(["java", "-cp", str(d), "MathGuard"], text=True).strip(),
                    expected,
                )

            # 8. C# (.NET 10+ file-based run)
            if shutil.which("dotnet"):
                ver = subprocess.check_output(["dotnet", "--version"], text=True).strip()
                major = int(ver.split(".")[0]) if ver[:1].isdigit() else 0
                if major >= 10:
                    cs_f = d / "math_guard.cs"
                    cs_f.write_text(emit(self.doc, "csharp"), encoding="utf-8")
                    self.assertEqual(
                        subprocess.check_output(["dotnet", "run", str(cs_f)], text=True).strip(),
                        expected,
                    )

            # 9. SQL (SQLite3 in-memory live evaluation)
            sql_src = emit(self.doc, "sql")
            con = sqlite3.connect(":memory:")
            try:
                row = con.execute(sql_src).fetchone()
                self.assertEqual(str(row[0]), expected)
                bad_doc = json.loads(json.dumps(self.doc))
                bad_doc["entry"]["args"][2] = -5
                self.assertIsNone(con.execute(emit(bad_doc, "sql")).fetchone()[0])
            finally:
                con.close()

            # 10. PowerShell (pwsh / powershell.exe live evaluation)
            ps = shutil.which("pwsh") or shutil.which("powershell")
            if ps:
                ps_f = d / "math_guard.ps1"
                ps_f.write_text(emit(self.doc, "powershell"), encoding="utf-8")
                self.assertEqual(
                    subprocess.check_output([ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(ps_f)], text=True).strip(),
                    expected,
                )

            # 11. GLSL 450 compute shader -> SPIR-V validation (glslangValidator + spirv-val)
            glslang = shutil.which("glslangValidator")
            if glslang:
                comp_f = d / "math_guard.comp"
                spv_f = d / "math_guard.spv"
                comp_f.write_text(emit(self.doc, "glsl"), encoding="utf-8")
                subprocess.check_call([glslang, "-V", str(comp_f), "-o", str(spv_f)])
                self.assertTrue(spv_f.exists() and spv_f.stat().st_size > 0)
                spirv_val = shutil.which("spirv-val")
                if spirv_val:
                    subprocess.check_call([spirv_val, str(spv_f)])

            # 12. LLVM IR (.ll -> .bc via llvm-as)
            llvm_as = shutil.which("llvm-as")
            if llvm_as:
                ll_f = d / "math_guard.ll"
                bc_f = d / "math_guard.bc"
                ll_f.write_text(emit(self.doc, "llvm_ir"), encoding="utf-8")
                subprocess.check_call([llvm_as, str(ll_f), "-o", str(bc_f)])
                self.assertTrue(bc_f.exists() and bc_f.stat().st_size > 0)

            # 13. POSIX sh (syntax + live execution, preferring MSYS2 /usr/bin/sh on Windows)
            msys_sh = Path(r"C:\msys64\usr\bin\sh.exe")
            sh_bin = str(msys_sh) if msys_sh.exists() else shutil.which("sh")
            if sh_bin:
                sh_f = d / "math_guard.sh"
                sh_f.write_text(emit(self.doc, "sh"), encoding="utf-8")
                subprocess.check_call([sh_bin, "-n", str(sh_f)])
                self.assertEqual(subprocess.check_output([sh_bin, str(sh_f)], text=True).strip(), expected)
                bad_doc = json.loads(json.dumps(self.doc))
                bad_doc["entry"]["args"][2] = -5
                bad_sh = d / "math_guard_bad.sh"
                bad_sh.write_text(emit(bad_doc, "sh"), encoding="utf-8")
                rc = subprocess.call([sh_bin, str(bad_sh)], stderr=subprocess.DEVNULL)
                self.assertNotEqual(rc, 0)

            # 14. AWK (gawk / awk live execution)
            msys_gawk = Path(r"C:\msys64\usr\bin\gawk.exe")
            awk_bin = str(msys_gawk) if msys_gawk.exists() else (shutil.which("gawk") or shutil.which("awk"))
            if awk_bin:
                awk_f = d / "math_guard.awk"
                awk_f.write_text(emit(self.doc, "awk"), encoding="utf-8")
                self.assertEqual(subprocess.check_output([awk_bin, "-f", str(awk_f)], text=True).strip(), expected)
                bad_doc = json.loads(json.dumps(self.doc))
                bad_doc["entry"]["args"][2] = -5
                bad_awk = d / "math_guard_bad.awk"
                bad_awk.write_text(emit(bad_doc, "awk"), encoding="utf-8")
                rc = subprocess.call([awk_bin, "-f", str(bad_awk)], stderr=subprocess.DEVNULL)
                self.assertNotEqual(rc, 0)

            # 15. x86-64 SysV64 assembly (GNU as -> ELF/COFF object + objdump verification)
            msys_as = Path(r"C:\msys64\mingw64\bin\as.exe")
            as_bin = str(msys_as) if msys_as.exists() else shutil.which("as")
            if as_bin:
                s_f = d / "math_guard.s"
                o_f = d / "math_guard.o"
                s_src = emit(self.doc, "x86_64_asm")
                self.assertIn(".globl ", s_src)
                self.assertIn("ud2", s_src)
                s_f.write_text(s_src, encoding="utf-8")
                subprocess.check_call([as_bin, "--64", str(s_f), "-o", str(o_f)])
                self.assertTrue(o_f.exists() and o_f.stat().st_size > 0)


if __name__ == "__main__":
    unittest.main()
