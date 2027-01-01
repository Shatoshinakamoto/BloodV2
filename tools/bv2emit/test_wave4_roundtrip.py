#!/usr/bin/env python3
"""Unit tests for Wave 4 unified emitters, JSON adapter stamping, BFS `workspace_setup`, and `bv2_llm_api` (`BV2-ENT-21..23`)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import adapter_stamp  # noqa: E402
import bv2_debug  # noqa: E402
import bv2_llm_api  # noqa: E402
import bv2emit  # noqa: E402
import bv2parse  # noqa: E402
import industry_extra_emitters  # noqa: E402
import shadow_workspace  # noqa: E402
import workspace_setup  # noqa: E402

BV2_MULTI_V2 = """\
module nexus_wave4;
#[profile(hosted)]
fn compute_quota(limit_val: i64, used_val: i64) -> i64 needs [] fails [] requires(used_val >= 0) requires(limit_val >= used_val) { ((limit_val - used_val) * 3) + 11 }
#[profile(hosted)]
fn nexus_feature_delta_v2(base_val: i64, boost_val: i64) -> i64 needs [] fails [] requires(base_val >= 0) requires(boost_val >= 0) { (base_val * 2) + boost_val }
entry compute_quota(100, 58);
"""


class TestWave4Unified(unittest.TestCase):
    def test_all_60plus_targets_emit_multifunction_and_verify_stamp(self) -> None:
        doc = bv2parse.parse_bv2(BV2_MULTI_V2)
        all_langs = bv2emit.get_all_langs()
        self.assertGreaterEqual(len(all_langs), 60)
        for lang in all_langs:
            src = bv2emit.emit_any(doc, lang)
            prefix = bv2_debug.COMMENT_PREFIX[lang]
            if prefix == "/*":
                digest = adapter_stamp.ir_canonical_sha256(doc)
                stamped = f"      * @generated sha256:{digest} — DO NOT EDIT BY HAND (BV2-ENT-19)\n" + src
            else:
                stamped = adapter_stamp.stamp_adapter(src, doc, comment_prefix=prefix)
            ver = adapter_stamp.verify_adapter_stamp(stamped, doc)
            self.assertTrue(ver["ok"], f"{lang}: {ver}")
            if lang == "blueprint_ir_u39":
                obj = json.loads(stamped)
                self.assertIn("_generated_stamp", obj)
                self.assertEqual(obj["function"], "compute_quota")
                self.assertTrue(any(f["name"] == "nexus_feature_delta_v2" for f in obj.get("additional_functions", [])))
            elif lang == "cobol_comp3":
                self.assertIn("NEXUS-FEATURE-DELTA-V2", stamped)
            elif lang in ("ue5_cpp", "csharp"):
                self.assertIn("NexusFeatureDeltaV2", stamped)
            else:
                self.assertIn("nexus_feature_delta_v2", stamped, lang)

    def test_workspace_setup_license_mit_and_recommended_tier0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sample"
            root.mkdir()
            (root / "LICENSE-MIT").write_text("MIT", encoding="utf-8")
            (root / "Cargo.toml").write_text('[package]\nname="x"\n', encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            ws = workspace_setup.detect_workspace(root)
            self.assertTrue(ws["env_state"]["license_present"])
            info = bv2_llm_api.inspect_workspace(root)
            self.assertIn("rust", info["recommended_tier0_checks"])

    def test_industry_extra_count(self) -> None:
        self.assertGreaterEqual(len(industry_extra_emitters.INDUSTRY_EXTRA_TARGETS), 32)
        self.assertEqual(shadow_workspace.infer_target_lang({"project_name": "cob-demo", "primary_ecosystems": [], "ecosystems": []}), "cobol_comp3")
        self.assertEqual(shadow_workspace.infer_target_lang({"project_name": "gd-demo", "primary_ecosystems": [], "ecosystems": []}), "gdscript")


if __name__ == "__main__":
    unittest.main()
