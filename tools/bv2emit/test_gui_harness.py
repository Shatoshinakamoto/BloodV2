#!/usr/bin/env python3
"""Unit & CCR-1/5 negative tests for Route C Phase 6a gui_harness."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from gui_harness import run_gui_trace

CFG = {
    "schema": "bloodv2.gui-harness-contract.v1",
    "backend": "cdp_headless",
    "focus_free": True,
    "hijack_physical_cursor": False,
    "egress_policy": "deny",
    "max_steps": 10,
    "timeout_seconds": 30,
    "max_frames": 20,
    "max_frame_bytes": 4_194_304,
    "idle_residual_mb": 0,
}


class MockDriver:
    def __init__(self, *, steal_at: int | None = None, leak_mb: int = 0) -> None:
        self.steal_at = steal_at
        self.leak_mb = leak_mb
        self.step = 0

    def foreground_id(self) -> str:
        if self.steal_at is not None and self.step >= self.steal_at:
            return "hwnd:stolen-focus"
        return "hwnd:user-editor-101"

    def a11y_tree(self) -> list[dict[str, Any]]:
        return [{"id": "btn-run", "role": "button", "label": "Run", "bounds": [10, 20, 80, 32]}]

    def perform(self, action: dict[str, Any]) -> dict[str, Any]:
        self.step += 1
        return {"ok": True}

    def teardown_residual_mb(self) -> int:
        return self.leak_mb


class GuiHarnessTests(unittest.TestCase):
    def test_focus_free_trace_writes_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "bundle"
            report = run_gui_trace(
                CFG,
                [
                    {"kind": "invoke_pattern", "target_id": "btn-run"},
                    {"kind": "type", "target_id": "input-search", "text": "hello"},
                ],
                MockDriver(),
                out_dir=out,
            )
            self.assertTrue(report["focus_preserved"])
            self.assertEqual(report["steps_executed"], 2)
            self.assertEqual(report["idle_residual_mb"], 0)
            self.assertTrue((out / "trace.jsonl").is_file())
            self.assertEqual(len(json.loads((out / "a11y-tree.json").read_text(encoding="utf-8"))), 1)

    def test_detects_focus_theft_and_idle_leak(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "CCR-1 violation"):
            run_gui_trace(CFG, [{"kind": "click", "target_id": "btn-run"}], MockDriver(steal_at=1))
        with self.assertRaisesRegex(RuntimeError, "CCR-5 violation"):
            run_gui_trace(CFG, [{"kind": "click", "target_id": "btn-run"}], MockDriver(leak_mb=12))


if __name__ == "__main__":
    unittest.main()
