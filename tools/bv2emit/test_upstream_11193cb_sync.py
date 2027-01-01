#!/usr/bin/env python3
"""Unit tests for Wave N6 upstream `anomalyco/blood` sync (`89c3c313f967..11193cbb1ecf`).

Covers clean-room ports across `tools/bv2emit/`:
  - `#14711` (`7f39995`): `workspace_setup.path_has_control_byte`
  - `#14695` (`7e16b73`): `workspace_setup.has_parent_segment_in` & `check_manifest_rel_path`
  - `#14673` (`eda3222`), `#14781` (`eb6172d`), `#14857` (`bdd04fa`): `workspace_setup.write_atomic`
  - `#14497` (`a9fbf92`): `sandbox_tier3_cache_tier5.Tier5CasIndex` atomic `0o600` non-symlink writes
  - `#13909` (`e3f285e`): `bv2_ir_v2.encode_json_str_with_options`
  - `#14769` (`ee377f2`): ASCII DEL (`0x7F`) & C0 control-char refusal in `bv2_ir_v2` and `bv2parse`
  - `#14783` (`951093e`): duplicate enum/constant (`bv2_ir_v2`) and function/param (`bv2parse`) refusal
  - `#14770` (`79653fa`): `is_valid_lane_bits`, `checked_lane_u64`, `checked_set_lane_u64`
  - `#14646` (`b38695c`): `check_no_nul_cstr`, `check_valid_section_id`, `check_macho_reloc_addr`
  - `#14792` (`3014b34`): `f16_bits_is_nan`, `eval_f16_icmp_cmp`, `emit_wat_f16_is_nan_i16`
"""
from __future__ import annotations

import copy
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bv2_ir_v2  # noqa: E402
import bv2parse  # noqa: E402
import sandbox_tier3_cache_tier5  # noqa: E402
import shadow_workspace  # noqa: E402
import workspace_setup  # noqa: E402


class TestUpstream11193cbSync(unittest.TestCase):
    def test_14711_path_has_control_byte(self) -> None:
        self.assertFalse(workspace_setup.path_has_control_byte("src/main.bv2"))
        self.assertFalse(workspace_setup.path_has_control_byte("a b~c"))  # 0x20 and 0x7e allowed
        self.assertFalse(workspace_setup.path_has_control_byte("caf\u0080e"))  # non-ASCII >= 0x80 allowed
        for cp in (0x00, 0x01, 0x09, 0x0A, 0x0D, 0x1F, 0x7F):
            self.assertTrue(workspace_setup.path_has_control_byte(f"a{chr(cp)}b"), hex(cp))
        with self.assertRaisesRegex(ValueError, "CWE-22"):
            workspace_setup.safe_join_path("/tmp/root", "dir\x7fname")
        with self.assertRaisesRegex(ValueError, "CWE-22"):
            workspace_setup.safe_join_path("/tmp/root", "dir\nname")
        with self.assertRaisesRegex(ValueError, "CWE-22"):
            workspace_setup.safe_join_path("/tmp/\x00root", "ok.txt")

    def test_14695_has_parent_segment_in_and_manifest_path(self) -> None:
        # POSIX splits on '/' only
        self.assertTrue(workspace_setup.has_parent_segment_in("../a", "posix"))
        self.assertTrue(workspace_setup.has_parent_segment_in("a/../b", "posix"))
        self.assertTrue(workspace_setup.has_parent_segment_in("a/..", "posix"))
        self.assertTrue(workspace_setup.has_parent_segment_in("a/..b/c..d/..", "posix"))
        self.assertFalse(workspace_setup.has_parent_segment_in("a/..b/c..d", "posix"))
        self.assertFalse(workspace_setup.has_parent_segment_in(r"a\..\b", "posix"))

        # Windows non-verbatim skips root prefix and checks '/' and '\'
        self.assertTrue(workspace_setup.has_parent_segment_in(r"C:\foo\..\bar", "windows"))
        self.assertTrue(workspace_setup.has_parent_segment_in("C:/foo/../bar", "windows"))
        self.assertTrue(workspace_setup.has_parent_segment_in(r"C:..\bar", "windows"))
        self.assertTrue(workspace_setup.has_parent_segment_in(r"\\server\share\a\..\b", "windows"))
        self.assertFalse(workspace_setup.has_parent_segment_in(r"C:\foo\bar..baz", "windows"))
        self.assertFalse(workspace_setup.has_parent_segment_in(r"\\server\share\ok.txt", "windows"))

        # Windows strict verbatim '\\?\' treats '/' as literal, only '\' separates
        self.assertTrue(workspace_setup.has_parent_segment_in(r"\\?\C:\a\..\b", "windows"))
        self.assertFalse(workspace_setup.has_parent_segment_in(r"\\?\C:/../b", "windows"))

        with self.assertRaises(ValueError):
            workspace_setup.has_parent_segment_in("a/b", "plan9")

        # Manifest path validator + shadow_workspace._safe_child integration
        self.assertEqual(workspace_setup.check_manifest_rel_path("sub/ok.o"), "sub/ok.o")
        for bad in ("", "/abs", r"\abs", r"C:\abs", "C:rel", r"a\..\b", "a/../b", "bad\x00", "bad\x1f", "bad\x7f"):
            with self.assertRaisesRegex(ValueError, "CWE-22", msg=repr(bad)):
                workspace_setup.check_manifest_rel_path(bad)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "CWE-22"):
                shadow_workspace._safe_child(Path(tmp), r"sub\..\escape.py")
            with self.assertRaisesRegex(ValueError, "CWE-22"):
                shadow_workspace._safe_child(Path(tmp), "sub/\x7fbad.py")

    def test_14673_14781_14857_write_atomic_modes_and_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "artifact.bin"
            workspace_setup.write_atomic(target, b"hello", file_mode=0o600)
            self.assertEqual(target.read_bytes(), b"hello")

            # Overwrite preserves/updates content cleanly
            workspace_setup.write_atomic(target, b"world")
            self.assertEqual(target.read_bytes(), b"world")

            # Refuse invalid modes, control-byte paths, non-bytes, directories, and symlinks
            for bad_mode in (-1, 0o1000, 0o4644, True):
                with self.assertRaises(ValueError):
                    workspace_setup.write_atomic(target, b"x", file_mode=bad_mode)  # type: ignore[arg-type]
            with self.assertRaisesRegex(ValueError, "CWE-22"):
                workspace_setup.write_atomic(str(root / "bad\x00.bin"), b"x")
            with self.assertRaises(ValueError):
                workspace_setup.write_atomic(target, "not-bytes")  # type: ignore[arg-type]
            with self.assertRaisesRegex(ValueError, "non-regular"):
                workspace_setup.write_atomic(root, b"x")

            fake_lnk = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            with mock.patch("os.lstat", return_value=fake_lnk):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    workspace_setup.write_atomic(root / "link.bin", b"x")

            # On non-Windows or mocked POSIX fchmod, verify mode preservation strips 0o7000
            fchmod_calls: list[int] = []
            fake_reg = os.stat_result((stat.S_IFREG | 0o4751, 0, 0, 1, 0, 0, 5, 0, 0, 0))
            with mock.patch("workspace_setup._supports_posix_file_mode", return_value=True):
                with mock.patch.object(workspace_setup.os, "fchmod", create=True, side_effect=lambda _fd, m: fchmod_calls.append(m)):
                    with mock.patch("workspace_setup.os.lstat", return_value=fake_reg):
                        with mock.patch("workspace_setup.refuse_if_symlink"):
                            workspace_setup.write_atomic(target, b"posix-preserve")
                            workspace_setup.write_atomic(target, b"posix-explicit", file_mode=0o600)
            self.assertEqual(fchmod_calls, [0o751, 0o600])

    def test_14497_tier5_cas_uses_atomic_0600_and_refuses_symlink_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cas"
            cas = sandbox_tier3_cache_tier5.Tier5CasIndex(
                root,
                max_bytes=64,
                free_ram_fn=lambda: sandbox_tier3_cache_tier5.MIN_FREE_OS_RAM_BYTES,
            )
            modes: list[int | None] = []
            orig = workspace_setup.write_atomic

            def spy(path: str | Path, data: bytes, *, file_mode: int | None = None) -> Path:
                modes.append(file_mode)
                return orig(path, data, file_mode=file_mode)

            with mock.patch.object(workspace_setup, "write_atomic", side_effect=spy):
                res = cas.put_bytes("wasi", b"frame-v3")
            self.assertEqual(cas.get_bytes(res["sha256"]), b"frame-v3")
            self.assertEqual(modes, [0o600, 0o600])

    def test_13909_json_str_escape_options(self) -> None:
        raw = "a\nb\tc\u0001\"\\\x7f\u2028\u2029z"
        default_enc = bv2_ir_v2.encode_json_str_with_options(raw)
        self.assertEqual(json.loads(default_enc), raw)
        self.assertIn("\\n", default_enc)
        self.assertIn("\\t", default_enc)
        self.assertIn("\\u0001", default_enc)
        self.assertNotIn("\\u2028", default_enc)
        self.assertNotIn("\\u007f", default_enc)

        strict_enc = bv2_ir_v2.encode_json_str_with_options(
            raw,
            escape_line_separators=True,
            escape_controls_unicode=True,
            escape_del=True,
        )
        self.assertEqual(json.loads(strict_enc), raw)
        self.assertIn("\\u000a", strict_enc)
        self.assertIn("\\u0009", strict_enc)
        self.assertIn("\\u0001", strict_enc)
        self.assertIn("\\u007f", strict_enc)
        self.assertIn("\\u2028", strict_enc)
        self.assertIn("\\u2029", strict_enc)
        self.assertIn('\\"', strict_enc)
        self.assertIn("\\\\", strict_enc)
        self.assertNotIn("\\n", strict_enc)

        with self.assertRaises(ValueError):
            bv2_ir_v2.encode_json_str_with_options("\ud800")

    def test_14769_del_and_control_bytes_rejected(self) -> None:
        doc = copy.deepcopy(bv2_ir_v2.sample_bv2_ir_v2_module())
        doc["constants"].append({"name": "bad_del", "type": "str", "value": "hi\x7fbye"})
        with self.assertRaisesRegex(ValueError, "007F"):
            bv2_ir_v2.validate_bv2_ir_v2(doc)

        raw = json.dumps(bv2_ir_v2.sample_bv2_ir_v2_module()).encode("utf-8") + b"\x7f"
        with self.assertRaisesRegex(ValueError, "007F"):
            bv2_ir_v2.parse_bv2_ir_v2_bytes(raw)

        for bad_ch in ("\x00", "\x1f", "\x7f"):
            with self.assertRaisesRegex(bv2parse.ParseError, "control char"):
                bv2parse.parse_bv2(f"module m;\nfn f(x: i64) -> i64 {{ x }} // {bad_ch}\nentry f(1);\n")

    def test_14783_duplicate_enums_constants_functions_params_rejected(self) -> None:
        doc_dup_enum = copy.deepcopy(bv2_ir_v2.sample_bv2_ir_v2_module())
        doc_dup_enum["enums"].append(copy.deepcopy(doc_dup_enum["enums"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate enum"):
            bv2_ir_v2.validate_bv2_ir_v2(doc_dup_enum)

        doc_dup_const = copy.deepcopy(bv2_ir_v2.sample_bv2_ir_v2_module())
        doc_dup_const["constants"].append(
            {"name": doc_dup_const["constants"][0]["name"], "type": "i64", "value": 7}
        )
        with self.assertRaisesRegex(ValueError, "duplicate constant"):
            bv2_ir_v2.validate_bv2_ir_v2(doc_dup_const)

        with self.assertRaisesRegex(bv2parse.ParseError, "duplicate function"):
            bv2parse.parse_bv2(
                "module m;\nfn f(x: i64) -> i64 { x }\nfn f(y: i64) -> i64 { y }\nentry f(1);\n"
            )
        with self.assertRaisesRegex(bv2parse.ParseError, "duplicate parameter"):
            bv2parse.parse_bv2("module m;\nfn f(x: i64, x: i64) -> i64 { x }\nentry f(1, 2);\n")

    def test_14770_rval_lane_bits_validation(self) -> None:
        for valid in (1, 2, 4, 8, 16, 32, 64):
            self.assertTrue(bv2_ir_v2.is_valid_lane_bits(valid), valid)
        for invalid in (0, 3, 6, 12, 24, 48, 63, 65, 128, 256, 0xFFFFFFFF, -8, True, False):
            self.assertFalse(bv2_ir_v2.is_valid_lane_bits(invalid), invalid)

        words = [0, 0, 0, 0]
        words = bv2_ir_v2.checked_set_lane_u64(words, 8, 9, 0xAB)  # word 1, bit 8
        self.assertEqual(bv2_ir_v2.checked_lane_u64(words, 8, 9), 0xAB)
        words = bv2_ir_v2.checked_set_lane_u64(words, 1, 255, 1)
        self.assertEqual(bv2_ir_v2.checked_lane_u64(words, 1, 255), 1)
        words = bv2_ir_v2.checked_set_lane_u64(words, 64, 3, 0xDEADBEEFCAFEBABE)
        self.assertEqual(bv2_ir_v2.checked_lane_u64(words, 64, 3), 0xDEADBEEFCAFEBABE)

        # Invalid widths & out-of-range lanes leave register unchanged and return 0
        before = list(words)
        self.assertEqual(bv2_ir_v2.checked_lane_u64(words, 24, 0), 0)
        self.assertEqual(bv2_ir_v2.checked_lane_u64(words, 8, 32), 0)
        self.assertEqual(bv2_ir_v2.checked_set_lane_u64(words, 24, 0, 0xFF), before)
        self.assertEqual(bv2_ir_v2.checked_set_lane_u64(words, 64, 4, 1), before)

    def test_14646_obj_nul_sec_id_and_macho_reloc_bounds(self) -> None:
        self.assertEqual(bv2_ir_v2.check_no_nul_cstr("main_sym"), "main_sym")
        with self.assertRaisesRegex(ValueError, "NUL"):
            bv2_ir_v2.check_no_nul_cstr("bad\x00sym")
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            bv2_ir_v2.check_no_nul_cstr("\ud800")

        self.assertEqual(bv2_ir_v2.check_valid_section_id(0, 3), 0)
        self.assertEqual(bv2_ir_v2.check_valid_section_id(2, 3), 2)
        for bad_sec in (-1, 3, 99, True):
            with self.assertRaises(ValueError):
                bv2_ir_v2.check_valid_section_id(bad_sec, 3)

        self.assertEqual(bv2_ir_v2.check_macho_reloc_addr(0), 0)
        self.assertEqual(bv2_ir_v2.check_macho_reloc_addr(0x7FFFFFFF), 0x7FFFFFFF)
        for bad_addr in (-1, 0x80000000, 0x100000000, False):
            with self.assertRaises(ValueError):
                bv2_ir_v2.check_macho_reloc_addr(bad_addr)

    def test_14792_wasm_f16_icmp_and_nan(self) -> None:
        pos_zero = 0x0000
        neg_zero = 0x8000
        one = 0x3C00
        two = 0x4000
        neg_one = 0xBC00
        pos_inf = 0x7C00
        neg_inf = 0xFC00
        qnan = 0x7E00

        self.assertFalse(bv2_ir_v2.f16_bits_is_nan(pos_inf))
        self.assertFalse(bv2_ir_v2.f16_bits_is_nan(neg_inf))
        self.assertTrue(bv2_ir_v2.f16_bits_is_nan(qnan))
        self.assertTrue(bv2_ir_v2.f16_bits_is_nan(0x7C01))

        self.assertTrue(bv2_ir_v2.eval_f16_icmp_cmp(pos_zero, neg_zero, "eq"))
        self.assertFalse(bv2_ir_v2.eval_f16_icmp_cmp(pos_zero, neg_zero, "ne"))
        self.assertTrue(bv2_ir_v2.eval_f16_icmp_cmp(neg_one, one, "lt"))
        self.assertTrue(bv2_ir_v2.eval_f16_icmp_cmp(one, two, "lt"))
        self.assertTrue(bv2_ir_v2.eval_f16_icmp_cmp(pos_inf, neg_inf, "gt"))
        self.assertFalse(bv2_ir_v2.eval_f16_icmp_cmp(qnan, qnan, "eq"))
        self.assertTrue(bv2_ir_v2.eval_f16_icmp_cmp(qnan, one, "ne"))
        for op in ("lt", "le", "gt", "ge"):
            self.assertFalse(bv2_ir_v2.eval_f16_icmp_cmp(qnan, one, op), op)

        wat_expr = bv2_ir_v2.emit_wat_f16_is_nan_i16("$bits")
        self.assertIn("i32.gt_u", wat_expr)
        self.assertNotIn("fcmp", wat_expr)
        with self.assertRaises(ValueError):
            bv2_ir_v2.emit_wat_f16_is_nan_i16("bad;local")
        with self.assertRaises(ValueError):
            bv2_ir_v2.f16_bits_is_nan(0x10000)


if __name__ == "__main__":
    unittest.main()
