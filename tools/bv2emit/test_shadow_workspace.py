#!/usr/bin/env python3
"""Tests for BloodV2 dedicated non-destructive conversion workspace manager."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import shadow_workspace


class ShadowWorkspaceTests(unittest.TestCase):
    def test_init_export_diff_and_hand_edit_drift_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "my-py-app"
            src.mkdir()
            (src / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            (src / "app.py").write_text("print('orig')\n", encoding="utf-8")
            ws = root / "my-py-app-bv2"

            manifest = shadow_workspace.init_workspace(src, ws)
            self.assertEqual(manifest["schema"], "bloodv2.shadow-workspace.v1")
            self.assertEqual(manifest["target_lang"], "python")
            self.assertTrue(manifest["target_lang_auto_inferred"])
            self.assertTrue((ws / "config" / "nexus-workspace.json").is_file())
            self.assertTrue((ws / "src_bv2" / "nexus_guard.bv2").is_file())

            # Staged export never mutates original repo by default
            rep = shadow_workspace.build_and_export(ws, apply_to_source=False)
            self.assertTrue(rep["ok"])
            self.assertFalse((src / "nexus_generated" / "nexus_guard.py").exists())
            patch_txt = Path(rep["release_diff_patch"]).read_text(encoding="utf-8")
            self.assertIn("remaining_budget", patch_txt)

            # Explicit apply writes release-ready file back into original layout
            rep2 = shadow_workspace.build_and_export(ws, apply_to_source=True)
            out_file = src / "nexus_generated" / "nexus_guard.py"
            self.assertTrue(out_file.is_file())
            self.assertEqual(rep2["applied"], ["nexus_generated/nexus_guard.py"])

            # Hand-editing exported file triggers R4 drift guard & refuses silent overwrite
            out_file.write_text("# hand-edited\n", encoding="utf-8")
            st = shadow_workspace.check_status(ws)
            self.assertEqual(st["hand_edited_exports"], ["nexus_generated/nexus_guard.py"])
            with self.assertRaisesRegex(ValueError, "drift guard"):
                shadow_workspace.build_and_export(ws, apply_to_source=True)

            # Audit JSONL trace persisted
            lines = (ws / "traces" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertTrue(json.loads(lines[-1])["ok"])

    def test_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "CWE-22"):
                shadow_workspace._safe_child(Path(tmp), "../escape.py")


if __name__ == "__main__":
    unittest.main()
