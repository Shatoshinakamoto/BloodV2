#!/usr/bin/env python3
"""Unit tests for Wave N8 upstream `anomalyco/blood` sync (`c2173f48e1cd..01e26e9597d0`).

Covers clean-room ports across `tools/bv2emit/`:
  - `#14912` (`012adf0b`): reject duplicate JSON object keys in `bv2_ir_v2` and `slsa_provenance_v1`
  - `#15002` (`a6009670`): `bv2_ir_v2.check_macho_name16` (NUL, invalid UTF-8, >16 UTF-8 bytes)
  - `#14867` (`8969238d`) & `#14978` (`ac92507a`): `workspace_setup` Windows reserved DOS device names,
    trailing dots/spaces, and NTFS alternate data stream (`:`) rejection
  - `#15047` (`62c5a384`): `shadow_workspace.check_export_collisions` (case-folded and basename collisions)
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bv2_ir_v2  # noqa: E402
import shadow_workspace  # noqa: E402
import slsa_provenance_v1  # noqa: E402
import workspace_setup  # noqa: E402


class TestUpstream01e26e9Sync(unittest.TestCase):
    def test_14912_reject_duplicate_json_keys(self) -> None:
        doc = bv2_ir_v2.sample_bv2_ir_v2_module()
        raw = json.dumps(doc)
        # Inject a duplicate top-level key ("module") directly before the final brace.
        dup_raw = (raw[:-1] + ',"module":"bv2_ir_v2_shadow"}').encode("utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            bv2_ir_v2.parse_bv2_ir_v2_bytes(dup_raw)

        # Duplicate nested object key must also fail closed.
        nested_dup = raw.replace(
            '"range_cast_ok": {',
            '"range_cast_ok": {"value": 1, ',
            1,
        )
        if nested_dup == raw:
            nested_dup = raw.replace(
                '"range_cast_ok":{',
                '"range_cast_ok":{"value":1,',
                1,
            )
        self.assertNotEqual(nested_dup, raw)
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            bv2_ir_v2.parse_bv2_ir_v2_bytes(nested_dup.encode("utf-8"))

        # Bundle unpack must reject duplicate JSON keys in both bytes and str forms.
        bundle = bv2_ir_v2.pack_bv2_ir_v2_bundle(doc)
        dup_bundle_str = json.dumps(bundle)[:-1] + ',"size_bytes":1}'
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(dup_bundle_str)
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            bv2_ir_v2.unpack_bv2_ir_v2_bundle(dup_bundle_str.encode("utf-8"))

        # SLSA provenance bounded JSON loader must also fail closed on duplicate keys.
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            slsa_provenance_v1._parse_json_bounded(b'{"a":1,"a":2}')
        self.assertEqual(slsa_provenance_v1._parse_json_bounded(b'{"a":1,"b":2}'), {"a": 1, "b": 2})

    def test_15002_check_macho_name16(self) -> None:
        self.assertEqual(bv2_ir_v2.check_macho_name16("__TEXT"), "__TEXT")
        exact_16 = "__text_section01"
        self.assertEqual(len(exact_16.encode("utf-8")), 16)
        self.assertEqual(bv2_ir_v2.check_macho_name16(exact_16), exact_16)

        with self.assertRaisesRegex(ValueError, "16-byte"):
            bv2_ir_v2.check_macho_name16("__text_section012")
        # Multi-byte UTF-8 counts bytes, not code points (9 x 2-byte chars = 18 bytes).
        with self.assertRaisesRegex(ValueError, "16-byte"):
            bv2_ir_v2.check_macho_name16("\u00e9" * 9)
        for bad in ("\x00__text", "__te\x00xt", "__text\x00"):
            with self.assertRaisesRegex(ValueError, "NUL"):
                bv2_ir_v2.check_macho_name16(bad)
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            bv2_ir_v2.check_macho_name16("\ud800")

    def test_14867_14978_windows_reserved_devices_trailing_and_streams(self) -> None:
        for dev in (
            "nul",
            "NUL",
            "nul.blood",
            "CON.txt",
            "prn",
            "aux.o",
            "com1",
            "COM9.foo.bar",
            "lpt1",
            "LPT9.log",
        ):
            self.assertTrue(workspace_setup.is_win_reserved_device_name(dev), dev)
            with self.assertRaisesRegex(ValueError, "reserved device"):
                workspace_setup.check_manifest_rel_path(f"sub/{dev}")
            with self.assertRaisesRegex(ValueError, "reserved device"):
                workspace_setup.safe_join_path("/tmp/root", f"sub/{dev}")

        # Trailing space on a reserved device name is rejected by both predicates.
        self.assertTrue(workspace_setup.is_win_reserved_device_name("nul "))
        with self.assertRaisesRegex(ValueError, "trailing dot/space"):
            workspace_setup.check_manifest_rel_path("sub/nul ")
        with self.assertRaisesRegex(ValueError, "trailing dot/space"):
            workspace_setup.safe_join_path("/tmp/root", "sub/nul ")

        for bad_other in ("foo.", "foo ", "sub/bar./ok.py", "sub/bar /ok.py", "file.txt:ads", "a:b/c.py"):
            with self.assertRaisesRegex(ValueError, "CWE-22", msg=repr(bad_other)):
                workspace_setup.check_manifest_rel_path(bad_other)
            with self.assertRaisesRegex(ValueError, "CWE-22", msg=repr(bad_other)):
                workspace_setup.safe_join_path("/tmp/root", bad_other)

        # Valid dotfiles, `./` prefixes, and near-miss names remain accepted.
        for ok in (".gitignore", "./src/main.bv2", ".vscode/tasks.nexus.json", "null.blood", "console.py", "com10.txt", "lpt0.txt"):
            self.assertEqual(workspace_setup.check_manifest_rel_path(ok), ok)
            self.assertIsNotNone(workspace_setup.safe_join_path("/tmp/root", ok))

    def test_15047_shadow_workspace_export_collisions(self) -> None:
        # Distinct basenames and dirs pass.
        shadow_workspace.check_export_collisions(
            {"a.bv2": "pkg_a/alpha.py", "b.bv2": "pkg_b/beta.py"},
            case_fold=True,
        )

        # ASCII case-folded export path collision rejected when case_fold=True.
        with self.assertRaisesRegex(ValueError, "collision"):
            shadow_workspace.check_export_collisions(
                {"a.bv2": "out/Guard.py", "b.bv2": "out/guard.py"},
                case_fold=True,
            )

        # Distinct export dirs still collide in flat `generated/` dir.
        with self.assertRaisesRegex(ValueError, "generated basename collision"):
            shadow_workspace.check_export_collisions(
                {"a.bv2": "dir_a/guard.py", "b.bv2": "dir_b/guard.py"},
                case_fold=False,
            )

        # Case-folded basename collision rejected when case_fold=True, allowed when False.
        with self.assertRaisesRegex(ValueError, "generated basename collision"):
            shadow_workspace.check_export_collisions(
                {"a.bv2": "dir_a/Guard.py", "b.bv2": "dir_b/guard.py"},
                case_fold=True,
            )
        shadow_workspace.check_export_collisions(
            {"a.bv2": "dir_a/Guard.py", "b.bv2": "dir_b/guard.py"},
            case_fold=False,
        )

        # Empty normalized target rejected cleanly.
        with self.assertRaisesRegex(ValueError, "empty normalized"):
            shadow_workspace.check_export_collisions({"a.bv2": "."})

        # `build_and_export` fails closed before writing any files.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "py-col"
            src.mkdir()
            (src / "pyproject.toml").write_text("[project]\nname='col'\n", encoding="utf-8")
            ws = root / "ws-col"
            shadow_workspace.init_workspace(src, ws, target_lang="python")
            mpath = ws / shadow_workspace.MANIFEST_NAME
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["export_map"] = {
                "nexus_guard.bv2": "out/Guard.py",
                "other.bv2": "out/guard.py",
            }
            mpath.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            with mock.patch.object(shadow_workspace, "host_path_case_folds", return_value=True):
                with self.assertRaisesRegex(ValueError, "collision"):
                    shadow_workspace.build_and_export(ws, apply_to_source=False, run_native_audit=False)
            self.assertEqual(list((ws / "generated").iterdir()), [])
            self.assertEqual(list((ws / "exports").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
