#!/usr/bin/env python3
"""Tests for automatic zero-friction workspace setup detector v3."""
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
            self.assertEqual(win["schema"], "bloodv2.nexus-workspace.v3")
            self.assertFalse(win["auto_execute_allowed"])
            self.assertEqual(win["primary_ecosystems"], ["c_cpp", "cmake", "go", "js_ts", "rust"])
            self.assertIn("rust_build_rs_implicit_inputs", win["opaque_cache_triggers"])
            self.assertIn("go_cgo_opaque_c_dep", win["opaque_cache_triggers"])
            self.assertIn("pnpm install --ignore-scripts --frozen-lockfile", win["opt_in_setup_steps"])
            self.assertTrue(any("tsc --noEmit --incremental" in c for c in win["tier0_inner_checks"]))

            lin = detect_workspace(r, target_os="linux")
            self.assertTrue(any("ftl-ts --noEmit --incremental" in c for c in lin["tier0_inner_checks"]))

    def test_emits_v3_bundle_and_splits_contrib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp) / "poly"
            (r / "contrib").mkdir(parents=True)
            (r / "main.c").write_text("int main(){return 0;}\n", encoding="utf-8")
            (r / "contrib" / "demo.pas").write_text("program d; begin end.\n", encoding="utf-8")
            (r / "package.json").write_text("{}", encoding="utf-8")
            (r / "app.svelte").write_text("<h1>Hi</h1>\n", encoding="utf-8")
            (r / "main.zig").write_text("pub fn main() void {}\n", encoding="utf-8")
            (r / "build.zig").write_text("", encoding="utf-8")
            (r / "rule.rego").write_text("package p\n", encoding="utf-8")
            (r / "a.move").write_text("module a::b {}\n", encoding="utf-8")
            (r / "a.el").write_text("(provide 'a)\n", encoding="utf-8")

            cfg = detect_workspace(r, target_os="windows")
            self.assertIn("c_cpp", cfg["primary_ecosystems"])
            self.assertIn("pascal", cfg["contrib_ecosystems"])
            self.assertNotIn("pascal", cfg["primary_ecosystems"])
            for eco in ("svelte", "zig", "rego", "move", "emacs_lisp"):
                self.assertIn(eco, cfg["primary_ecosystems"])

            out = Path(tmp) / "bundle"
            written = emit_starter_bundle(cfg, out)
            self.assertIn(".nexus-editorconfig", written)
            self.assertIn(".vscode/tasks.nexus.json", written)
            self.assertIn(".nexus-tsconfig-snippet.json", written)
            self.assertIn(".nexus-clangd.yaml", written)
            loaded = json.loads((out / "nexus-workspace.json").read_text(encoding="utf-8"))
            self.assertFalse(loaded["auto_execute_allowed"])


if __name__ == "__main__":
    unittest.main()
