#!/usr/bin/env python3
"""Tests for nexus-blood adaptive LLM API, arena.ai sandbox-only mode, SARIF lint & GUI diff."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import bv2_debug
import bv2_llm_api
import bv2parse

CLEAN_BV2 = """\
module guard_api;
#[profile(hosted)]
fn remaining_budget(cap: i64, used: i64) -> i64 needs [] fails [] requires(used >= 0) requires(cap >= used) { cap - used }
entry remaining_budget(100, 58);
"""

OVERFLOW_BV2 = """\
module ovf_mod;
#[profile(hosted)]
fn explode(x: i64) -> i64 needs [] fails [] { x * x }
entry explode(10000000000);
"""


class _MockGuiDriver:
    def __init__(self, *, steal_focus: bool = False) -> None:
        self._fg = "editor-1"
        self._steal = steal_focus
        self._count = 0

    def foreground_id(self) -> str:
        return self._fg

    def a11y_tree(self) -> list[dict[str, object]]:
        return [{"id": "btn-run", "role": "button", "label": f"Runs: {self._count}"}]

    def perform(self, action: dict[str, object]) -> dict[str, object]:
        if action["kind"] == "click":
            self._count += 1
        if self._steal:
            self._fg = "popup-stolen"
        return {"ok": True}

    def teardown_residual_mb(self) -> int:
        return 0


class Bv2LlmApiTests(unittest.TestCase):
    def test_sandbox_only_emits_handoff_and_never_claims_native_compiled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "sandbox_out"
            res = bv2_llm_api.adaptive_check(
                CLEAN_BV2,
                target_langs=["rust", "c", "ts", "sql"],
                sandbox_only=True,
                emit_dir=out_dir,
            )
            self.assertEqual(res["status"], "sandbox_verified_only")
            self.assertEqual(res["native_parity"], [])
            self.assertTrue(len(res["not_verified_in_sandbox"]) >= 4)
            self.assertEqual(len(res["emitted_files"]), 4)
            self.assertGreater(res["token_savings"]["bytes_saved_pct"], 10.0)
            handoff = json.loads((out_dir / "verification-handoff.json").read_text(encoding="utf-8"))
            self.assertEqual(handoff["status"], "sandbox_verified_only")
            self.assertEqual({t["lang"] for t in handoff["targets"]}, {"rust", "c", "ts", "sql"})
            self.assertIn("@generated sha256:", (out_dir / "guard_api.rs").read_text(encoding="utf-8"))

    def test_lint_catches_missing_requires_and_i64_overflow_divergence(self) -> None:
        doc = bv2parse.parse_bv2(OVERFLOW_BV2)
        tr = bv2_debug.trace_ir(doc)
        self.assertTrue(any(w.startswith("i64:") for w in tr["overflow_warnings"]))

        lint = bv2_llm_api.lint_bv2(OVERFLOW_BV2, uri="ovf.bv2")
        self.assertEqual(lint["sarif"]["version"], "2.1.0")
        self.assertGreaterEqual(lint["errors"], 1)
        self.assertGreaterEqual(lint["warnings"], 1)
        rule_ids = {r["ruleId"] for r in lint["sarif"]["runs"][0]["results"]}
        self.assertIn("nexus-blood/missing-requires", rule_ids)
        self.assertIn("nexus-blood/integer-overflow-divergence", rule_ids)

    def test_gui_debug_session_semantic_diff_and_ccr1_violation(self) -> None:
        cfg = {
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
        res = bv2_llm_api.gui_debug_session(cfg, [{"kind": "click", "target_id": "btn-run"}], _MockGuiDriver())
        self.assertTrue(res["focus_preserved"])
        self.assertFalse(res["live_compositor_verified"])
        self.assertEqual(len(res["a11y_diff"]["changed"]), 1)
        self.assertEqual(res["a11y_diff"]["changed"][0]["after"]["label"], "Runs: 1")

        with self.assertRaises(RuntimeError):
            bv2_llm_api.gui_debug_session(cfg, [{"kind": "click", "target_id": "btn-run"}], _MockGuiDriver(steal_focus=True))

    def test_utf8_bom_source_parses_cleanly(self) -> None:
        res = bv2_llm_api.adaptive_check("\ufeff" + CLEAN_BV2, target_langs=["python"], sandbox_only=True)
        self.assertEqual(res["status"], "sandbox_verified_only")

    def test_expanded_bv2_debug_runs_available_compiled_targets(self) -> None:
        res = bv2_debug.auto_audit(CLEAN_BV2, target_langs=["python", "cpp", "rust", "go"], run_native=True)
        self.assertEqual(res["verdict"], "pass")
        statuses = {p["lang"]: p["status"] for p in res["native_parity"]}
        self.assertEqual(statuses["python"], "pass")
        for lang in ("cpp", "rust", "go"):
            self.assertIn(statuses[lang], ("pass", "skipped_no_runtime"))


if __name__ == "__main__":
    unittest.main()
