#!/usr/bin/env python3
"""Tests for automatic zero-friction workspace setup detector v2."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from workspace_setup import detect_workspace, emit_starter_bundle


class WorkspaceSetupTests(unittest.TestCase):
    def test_detects_ts_rust_go_cpp_and_opaque_triggers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            (r / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
            (r / "tsconfig.json").write_text("{}", encoding="utf-8")
            (r / "pnpm-lock.yaml").write_text("", encoding="utf-8")
            (r / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
            (r / "build.rs").write_text("fn main(){}", encoding="utf-8")
            (r / "go.mod").write_text("module example.com/x\n", encoding="utf-8")
            (r / "bridge.go").write_text('package x\n// #cgo LDFLAGS: -lm\nimport "C"\n', encoding="utf-8")
            (r / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.20)\n", encoding="utf-8")
            (r / "app.ts").write_text("export const a = 1;\n", encoding="utf-8")

            win = detect_workspace(r, target_os="windows")
            self.assertEqual(win["schema"], "bloodv2.nexus-workspace.v2")
            self.assertFalse(win["auto_execute_allowed"])
            self.assertEqual(win["ecosystems"], ["c_cpp", "cmake", "go", "js_ts", "rust"])
            self.assertIn("rust_build_rs_implicit_inputs", win["opaque_cache_triggers"])
            self.assertIn("go_cgo_opaque_c_dep", win["opaque_cache_triggers"])
            self.assertIn("pnpm install --ignore-scripts --frozen-lockfile", win["opt_in_setup_steps"])
            self.assertTrue(any("tsc --noEmit --incremental" in c for c in win["tier0_inner_checks"]))

            lin = detect_workspace(r, target_os="linux")
            self.assertTrue(any("ftl-ts --noEmit --incremental" in c for c in lin["tier0_inner_checks"]))

    def test_detects_polyglot_stacks_and_emits_safe_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp) / "poly"
            r.mkdir()
            (r / "package.json").write_text("{}", encoding="utf-8")
            (r / "main.zig").write_text("pub fn main() void {}\n", encoding="utf-8")
            (r / "build.zig").write_text("", encoding="utf-8")
            (r / "top.sv").write_text("module top; endmodule\n", encoding="utf-8")
            (r / "proof.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
            (r / "mod.ex").write_text("defmodule M do end\n", encoding="utf-8")
            (r / "prog.f90").write_text("end program\n", encoding="utf-8")
            (r / "shader.wgsl").write_text("", encoding="utf-8")
            (r / "query.sql").write_text("SELECT 1;\n", encoding="utf-8")
            (r / "contract.sol").write_text("", encoding="utf-8")
            (r / "main.v").write_text("module top; endmodule\n", encoding="utf-8")

            cfg = detect_workspace(r, target_os="windows")
            for eco in ("js_ts", "zig", "hdl", "lean4", "elixir", "fortran", "wgsl", "sql", "solidity"):
                self.assertIn(eco, cfg["ecosystems"])
            self.assertIn("zig_comptime_build_script", cfg["opaque_cache_triggers"])

            out = Path(tmp) / "bundle"
            written = emit_starter_bundle(cfg, out)
            self.assertEqual(
                written,
                ["nexus-workspace.json", "dev-check.ps1", "dev-check.sh", ".nexus-tsconfig-snippet.json"],
            )
            loaded = json.loads((out / "nexus-workspace.json").read_text(encoding="utf-8"))
            self.assertFalse(loaded["auto_execute_allowed"])
            # Starter scripts must comment out commands (zero silent auto-exec).
            ps_txt = (out / "dev-check.ps1").read_text(encoding="utf-8")
            self.assertIn("# zig ast-check <file>", ps_txt)


if __name__ == "__main__":
    unittest.main()
