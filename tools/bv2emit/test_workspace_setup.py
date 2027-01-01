#!/usr/bin/env python3
"""Tests for automatic zero-friction workspace setup detector."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from workspace_setup import detect_workspace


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
            self.assertFalse(win["auto_execute_allowed"])
            self.assertEqual(win["ecosystems"], ["c_cpp", "go", "js_ts", "rust"])
            self.assertIn("rust_build_rs_implicit_inputs", win["opaque_cache_triggers"])
            self.assertIn("go_cgo_opaque_c_dep", win["opaque_cache_triggers"])
            self.assertIn("pnpm install --ignore-scripts --frozen-lockfile", win["opt_in_setup_steps"])
            self.assertTrue(any("tsc --noEmit --incremental" in c for c in win["tier0_inner_checks"]))

            lin = detect_workspace(r, target_os="linux")
            self.assertTrue(any("ftl-ts --noEmit --incremental" in c for c in lin["tier0_inner_checks"]))


if __name__ == "__main__":
    unittest.main()
