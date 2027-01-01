#!/usr/bin/env python3
"""Tests for BV2-IR v2 (8 targets live), #14329/#14391/#14324 sync, and bv2_gui_wizard."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bv2_gui_wizard  # noqa: E402
import bv2_ir_v2  # noqa: E402
import run_corpus_wave4_roundtrip as wave4  # noqa: E402
import shadow_workspace  # noqa: E402
import workspace_setup  # noqa: E402


def _snapshot(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root)).replace("\\", "/")] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


class TestBv2IrV2AndWizard(unittest.TestCase):
    def test_ir_v2_validation_rules(self) -> None:
        doc = bv2_ir_v2.sample_bv2_ir_v2_module()
        bv2_ir_v2.validate_bv2_ir_v2(doc)
        expected = bv2_ir_v2.eval_bv2_ir_v2(doc)
        self.assertEqual(expected["struct"], 42)
        self.assertEqual(expected["enum"], 55)
        self.assertEqual(expected["for"], 45)
        self.assertEqual(expected["while"], 15)
        self.assertEqual(expected["fuel_ok"], 0)
        self.assertEqual(expected["rc_ok"], 42)
        self.assertEqual(expected["rc_bad"], 0)
        self.assertEqual(expected["f_ok"], "3.75")
        self.assertEqual(expected["f_bad"], 0)
        self.assertEqual(expected["u8"], 36)
        self.assertEqual(expected["u16"], 9320)
        self.assertEqual(expected["cwrap"], 42)
        self.assertEqual(expected["utf8_len"], 11)

        # #14309 invalid range
        bad_rc = json.loads(json.dumps(doc))
        bad_rc["range_cast_ok"]["min"] = 200
        with self.assertRaises(ValueError):
            bv2_ir_v2.validate_bv2_ir_v2(bad_rc)
        # #14331 non-finite float rejected
        bad_f = json.loads(json.dumps(doc))
        bad_f["finite_float_ok"]["lhs"] = float("inf")
        with self.assertRaises(ValueError):
            bv2_ir_v2.validate_bv2_ir_v2(bad_f)
        # #14315 invalid narrow shift width
        bad_sh = json.loads(json.dumps(doc))
        bad_sh["narrow_shift_u8"]["width"] = 32
        with self.assertRaises(ValueError):
            bv2_ir_v2.validate_bv2_ir_v2(bad_sh)
        # #14305 transparent C wrapper rule
        bad_cw = json.loads(json.dumps(doc))
        bad_cw["c_wrapper"]["transparent"] = False
        with self.assertRaises(ValueError):
            bv2_ir_v2.validate_bv2_ir_v2(bad_cw)
        # Fuel bound cap
        bad_fuel = json.loads(json.dumps(doc))
        bad_fuel["while_loop"]["fuel"] = bv2_ir_v2.MAX_FUEL + 1
        with self.assertRaises(ValueError):
            bv2_ir_v2.validate_bv2_ir_v2(bad_fuel)
        # NUL byte rejected in UTF-8 string constant
        bad_str = json.loads(json.dumps(doc))
        bad_str["constants"][0]["value"] = "ok\x00bad"
        with self.assertRaises(ValueError):
            bv2_ir_v2.validate_bv2_ir_v2(bad_str)

    def test_all_8_targets_emit_and_live_host_matrix(self) -> None:
        doc = bv2_ir_v2.sample_bv2_ir_v2_module()
        expected_line = bv2_ir_v2.format_canonical_output(bv2_ir_v2.eval_bv2_ir_v2(doc))
        for tgt in bv2_ir_v2.ALL_TARGETS:
            code = bv2_ir_v2.emit_bv2_ir_v2(doc, tgt)
            self.assertTrue(len(code) > 100, tgt)

        exe_ext = ".exe" if os.name == "nt" else ""
        results: dict[str, str] = {}
        with tempfile.TemporaryDirectory(prefix="bv2_irv2_live_") as tmp:
            tdir = Path(tmp)

            # Python
            py_f = tdir / "prog.py"
            py_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "python"), encoding="utf-8", newline="\n")
            env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
            pr = subprocess.run([sys.executable, str(py_f)], capture_output=True, text=True, encoding="utf-8", env=env, timeout=15, check=False)
            self.assertEqual(pr.returncode, 0, pr.stderr)
            self.assertEqual(pr.stdout.strip(), expected_line)
            results["python"] = "verified"

            # C (both clang and gcc if present)
            c_f = tdir / "prog.c"
            c_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "c"), encoding="utf-8", newline="\n")
            for cc in ("clang", "gcc"):
                exe = shutil.which(cc)
                if not exe:
                    results[f"c:{cc}"] = "absent"
                    continue
                out_bin = tdir / f"c_{cc}{exe_ext}"
                cr = subprocess.run([exe, "-std=c17", "-Wall", "-Wextra", "-Werror", str(c_f), "-o", str(out_bin)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(cr.returncode, 0, f"{cc}: {cr.stderr}")
                rr = subprocess.run([str(out_bin)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected_line, cc)
                results[f"c:{cc}"] = "verified"

            # C++ (both clang++ and g++ if present)
            cpp_f = tdir / "prog.cpp"
            cpp_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "cpp"), encoding="utf-8", newline="\n")
            for cxx in ("clang++", "g++"):
                exe = shutil.which(cxx)
                if not exe:
                    results[f"cpp:{cxx}"] = "absent"
                    continue
                out_bin = tdir / f"cpp_{cxx}{exe_ext}"
                cr = subprocess.run([exe, "-std=c++20", "-Wall", "-Wextra", "-Werror", str(cpp_f), "-o", str(out_bin)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(cr.returncode, 0, f"{cxx}: {cr.stderr}")
                rr = subprocess.run([str(out_bin)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected_line, cxx)
                results[f"cpp:{cxx}"] = "verified"

            # Rust
            rustc = shutil.which("rustc")
            if rustc:
                rs_f = tdir / "prog.rs"
                rs_bin = tdir / f"prog_rs{exe_ext}"
                rs_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "rust"), encoding="utf-8", newline="\n")
                cr = subprocess.run([rustc, "--edition=2024", "-D", "warnings", str(rs_f), "-o", str(rs_bin)], capture_output=True, text=True, timeout=45, check=False)
                self.assertEqual(cr.returncode, 0, cr.stderr)
                rr = subprocess.run([str(rs_bin)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected_line)
                results["rust"] = "verified"
            else:
                results["rust"] = "absent"

            # Go
            go = shutil.which("go")
            if go:
                go_f = tdir / "prog.go"
                go_f.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "go"), encoding="utf-8", newline="\n")
                rr = subprocess.run([go, "run", str(go_f)], capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected_line)
                results["go"] = "verified"
            else:
                results["go"] = "absent"

            # JS & TS (Node)
            node = shutil.which("node")
            if node:
                for tgt, ext in (("js", "mjs"), ("ts", "ts")):
                    nf = tdir / f"prog.{ext}"
                    nf.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, tgt), encoding="utf-8", newline="\n")
                    rr = subprocess.run([node, str(nf)], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                    self.assertEqual(rr.returncode, 0, f"{tgt}: {rr.stderr}")
                    self.assertEqual(rr.stdout.strip(), expected_line, tgt)
                    results[tgt] = "verified"
            else:
                results["js"] = "absent"
                results["ts"] = "absent"

            # C# (.NET SDK)
            dotnet = shutil.which("dotnet")
            if dotnet:
                cproj = tdir / "cs_irv2"
                cproj.mkdir()
                (cproj / "cs_irv2.csproj").write_text(
                    '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
                    '<TargetFramework>net10.0</TargetFramework><ImplicitUsings>disable</ImplicitUsings></PropertyGroup></Project>\n',
                    encoding="utf-8",
                )
                (cproj / "Program.cs").write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "csharp"), encoding="utf-8", newline="\n")
                rr = subprocess.run([dotnet, "run", "--project", str(cproj), "-nologo"], capture_output=True, text=True, encoding="utf-8", timeout=90, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr + rr.stdout)
                last_line = rr.stdout.strip().splitlines()[-1] if rr.stdout.strip() else ""
                self.assertEqual(last_line, expected_line)
                results["csharp"] = "verified"
            else:
                results["csharp"] = "absent"

            # Java
            javac = shutil.which("javac")
            java = shutil.which("java")
            if javac and java:
                jf = tdir / "Bv2IrV2Prog.java"
                jf.write_text(bv2_ir_v2.emit_bv2_ir_v2(doc, "java"), encoding="utf-8", newline="\n")
                cr = subprocess.run([javac, "-encoding", "UTF-8", str(jf)], capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(cr.returncode, 0, cr.stderr)
                rr = subprocess.run([java, "-cp", str(tdir), "Bv2IrV2Prog"], capture_output=True, text=True, encoding="utf-8", timeout=15, check=False)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                self.assertEqual(rr.stdout.strip(), expected_line)
                results["java"] = "verified"
            else:
                results["java"] = "absent"

        self.assertGreaterEqual(sum(1 for v in results.values() if v == "verified"), 1)

    def test_14329_bare_drive_prefix_and_14391_lstat_symlink_refusal(self) -> None:
        # #14329 bare drive prefix safety
        self.assertTrue(workspace_setup.is_bare_drive_prefix("C:"))
        self.assertTrue(workspace_setup.is_bare_drive_prefix("A:"))
        self.assertFalse(workspace_setup.is_bare_drive_prefix("C:\\"))
        self.assertEqual(workspace_setup.normalize_drive_root("C:"), "C:\\")
        self.assertEqual(workspace_setup.normalize_drive_root("A:"), "A:\\")
        joined = workspace_setup.safe_join_path("C:", "work", "app.py")
        self.assertEqual(str(joined), "C:\\work\\app.py")
        joined_a = workspace_setup.safe_join_path("A:", "repo")
        self.assertEqual(str(joined_a), "A:\\repo")
        with mock.patch("workspace_setup.os.name", "posix"):
            self.assertEqual(
                str(workspace_setup.safe_join_path("C:", "work", "app.py")),
                "C:\\work\\app.py",
            )
        self.assertTrue(
            str(workspace_setup.safe_join_path("repo", "app.py")).endswith("app.py")
        )
        for bad_part in ("C:", "A:", "C:secret.py", "C:\\abs.py", "../esc.py", "/root"):
            with self.assertRaises(ValueError, msg=bad_part):
                workspace_setup.safe_join_path("C:", bad_part)

        with tempfile.TemporaryDirectory(prefix="bv2_14329_") as tmp:
            root = Path(tmp)
            for bad_rel in ("C:", "A:", "C:foo.py", "C:\\foo.py", "../escape.py", "/abs"):
                with self.assertRaisesRegex(ValueError, "CWE-22", msg=bad_rel):
                    shadow_workspace._safe_child(root, bad_rel)

            # #14391 deterministic mocked os.lstat symlink refusal
            fake_lnk = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            with mock.patch("workspace_setup.os.lstat", return_value=fake_lnk):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    workspace_setup.detect_workspace(root)
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    shadow_workspace.init_workspace(root, root / "ws")

            # Live symlink skipped during detect_workspace if OS permits symlinks
            (root / "real.py").write_text("x = 1\n", encoding="utf-8")
            try:
                os.symlink(root / "real.py", root / "link.py")
            except (OSError, NotImplementedError):
                pass
            else:
                ws = workspace_setup.detect_workspace(root)
                self.assertEqual(ws["files_scanned"], 1)

    def test_14324_wave4_shard_and_slowest(self) -> None:
        self.assertEqual(wave4.parse_shard_spec("1/3"), (1, 3))
        self.assertEqual(wave4.parse_shard_spec("3/3"), (3, 3))
        for bad in ("0/3", "4/3", "1/0", "abc", "1"):
            with self.assertRaises(ValueError, msg=bad):
                wave4.parse_shard_spec(bad)

        items = [f"r{i}" for i in range(10)]
        seen: list[str] = []
        for idx in (1, 2, 3):
            seen.extend(wave4.select_shard(items, idx, 3))
        self.assertEqual(sorted(seen), sorted(items))
        self.assertEqual(len(seen), len(set(seen)))

        sample = [
            {"repo": "a", "lang": "c", "ms": 12.5, "ok": True},
            {"repo": "b", "lang": "rust", "ms": 98.1, "ok": True},
            {"repo": "c", "lang": "go", "ms": 45.0, "ok": True},
        ]
        top2 = wave4.slowest_k(sample, 2)
        self.assertEqual([x["repo"] for x in top2], ["b", "c"])
        self.assertEqual(wave4.slowest_k(sample, 0), [])

        help_proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "run_corpus_wave4_roundtrip.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("--shard", help_proc.stdout)
        self.assertIn("--slowest", help_proc.stdout)

    def test_bv2_gui_wizard_readonly_license_and_honesty_badge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bv2_wiz_") as tmp:
            repo_mit = Path(tmp) / "mit_app"
            repo_mit.mkdir()
            (repo_mit / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge\n", encoding="utf-8")
            (repo_mit / "Cargo.toml").write_text('[package]\nname="x"\n', encoding="utf-8")
            (repo_mit / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            before = _snapshot(repo_mit)
            desc = bv2_gui_wizard.build_gui_wizard_descriptor(repo_mit)
            after = _snapshot(repo_mit)

            self.assertEqual(before, after, "bv2_gui_wizard must write 0 files")
            self.assertIs(desc["read_only"], True)
            self.assertEqual(desc["files_written"], 0)
            self.assertFalse(desc["auto_execute_allowed"])
            self.assertLess(desc["duration_ms"], 1000.0)
            self.assertTrue(desc["within_sla_1s"])
            self.assertIn("rust", desc["detected_stacks"]["primary_ecosystems"])
            self.assertEqual(desc["license_posture"]["spdx_guess"], "MIT")
            self.assertFalse(desc["license_posture"]["copyleft_boundary_warning"])
            self.assertTrue(desc["tier0_commands"])
            self.assertEqual(desc["verification_handoff"]["file"], "verification-handoff.json")
            self.assertEqual(desc["verification_handoff"]["status"], "sandbox_verified_only")
            self.assertEqual(desc["verification_handoff"]["honesty_badge"], "sandbox_verified_only")

            repo_agpl = Path(tmp) / "agpl_app"
            repo_agpl.mkdir()
            (repo_agpl / "LICENSE").write_text("GNU Affero General Public License v3 (AGPL-3.0)\n", encoding="utf-8")
            desc_agpl = bv2_gui_wizard.build_gui_wizard_descriptor(repo_agpl)
            self.assertEqual(desc_agpl["license_posture"]["spdx_guess"], "AGPL-3.0")
            self.assertTrue(desc_agpl["license_posture"]["copyleft_boundary_warning"])

            # CLI smoke check
            cli = subprocess.run(
                [sys.executable, "-B", str(HERE / "bv2_gui_wizard.py"), str(repo_mit), "--compact"],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(cli.returncode, 0, cli.stderr)
            parsed = json.loads(cli.stdout)
            self.assertEqual(parsed["verification_handoff"]["honesty_badge"], "sandbox_verified_only")


if __name__ == "__main__":
    unittest.main()
