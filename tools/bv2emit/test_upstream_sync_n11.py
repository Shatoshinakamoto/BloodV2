#!/usr/bin/env python3
"""Unit tests for Wave N11 upstream `anomalyco/blood` sync (`c60f6ee..cdfa1fa`) & `NXH-W12-01`."""
from __future__ import annotations

import json
import math
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import upstream_sync_n11 as n11  # noqa: E402

BV2EMIT_PY = HERE / "bv2emit.py"
HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")


def _ar_header(name: bytes, size: int) -> bytes:
    assert len(name) <= 16
    return (
        name.ljust(16, b" ")
        + b"0".ljust(12, b" ")
        + b"0".ljust(6, b" ")
        + b"0".ljust(6, b" ")
        + b"100644".ljust(8, b" ")
        + str(size).encode("ascii").ljust(10, b" ")
        + b"`\n"
    )


def _push_ar_member(buf: bytearray, name: bytes, body: bytes) -> None:
    buf.extend(_ar_header(name, len(body)))
    buf.extend(body)
    if len(body) & 1:
        buf.extend(b"\n")


class TestUpstreamSyncN11(unittest.TestCase):
    def test_ledger_has_43_unique_mit_entries_matching_summary(self) -> None:
        ledger = n11.UPSTREAM_N11_LEDGER
        self.assertEqual(len(ledger), 43)
        seen_shas: set[str] = set()
        seen_idx: list[str] = []
        for entry in ledger:
            sha = entry["sha"]
            self.assertRegex(sha, HEX40_RE)
            self.assertNotIn(sha, seen_shas)
            seen_shas.add(sha)
            seen_idx.append(entry["index"])
            self.assertIn(entry["status"], n11.VALID_STATUSES)
            self.assertEqual(entry["license"], "MIT")
            self.assertTrue(entry["pr"].startswith("#"))
            self.assertTrue(entry["title"])
            self.assertTrue(entry["reason"])
        self.assertEqual(seen_idx, [f"{i:03d}" for i in range(1, 44)])

        summary = n11.get_audit_summary()
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["total_commits"], 43)
        self.assertEqual(sum(summary["counts"].values()), 43)
        self.assertEqual(summary["upstream_license"], "MIT")
        self.assertEqual(summary["base_sha"], "c60f6ee26e8248112e1221ddf864954b28b537f1")
        self.assertEqual(summary["head_sha"], "cdfa1fa88422522d9c6b3ea11582d169a6e31fe5")
        self.assertEqual(
            set(summary["ported_prs"]),
            {"#15492", "#15504", "#15516", "#15517", "#15539", "#15546", "#15547"},
        )
        self.assertEqual(summary["counts"]["ported"], 7)

    def test_15492_symlink_aware_path_normalization(self) -> None:
        links = {
            "/root/link": "real/sub",
            "/root/root_leaf.o": "real/out.o",
            "/root/real/sub/leaf_link.o": "../dangling.o",
            "/root/real/sub/deep_link.o": "../new/sub/../deep.o",
            "/root/real/loop": "loop",
            "/root/real/rel_loop": "../real/rel_loop",
            "/cs/to_ci": "/ci/work",
            "/ci/to_cs": "/cs/work",
        }

        def fake_read_link(p: str) -> str | None:
            if p == "/root/real/nonutf8_dir":
                raise OSError("invalid utf-8 link")
            if p == "/root/real/empty_link":
                return ""
            return links.get(p)

        cases = [
            ("/root", "link/../exist.o", "/root/real/exist.o"),
            ("/root", "link/../out.o", "/root/real/out.o"),
            ("/root", "link/../out.o/", "/root/real/out.o"),
            ("/root", "link/../missing_dir/out.o", "/root/real/missing_dir/out.o"),
            ("/root", "link/..", "/root/real"),
            ("/root", "link/leaf_link.o", "/root/real/dangling.o"),
            ("/root", "link/deep_link.o", "/root/real/new/deep.o"),
            ("/root", "new/sub/../out.o", "/root/new/out.o"),
            ("/root", "link/new/sub/../out.o", "/root/real/sub/new/out.o"),
            ("/root", "link/../new/sub/../out.o", "/root/real/new/out.o"),
            ("/root", "missing/../root_leaf.o", "/root/real/out.o"),
            ("/root", "missing/../link/out.o", "/root/real/sub/out.o"),
            ("/root", "missing/../link/../out.o", "/root/real/out.o"),
            ("/root", "missing/../link/leaf_link.o", "/root/real/dangling.o"),
            ("/root", "out.o", "/root/out.o"),
            ("/root", "link/../loop", "/root/real/loop"),
            ("/root", "real/rel_loop", "/root/real/rel_loop"),
            ("/root", "link/../rel_loop", "/root/real/rel_loop"),
            ("/root", "link/../loop/a/../b", "/root/real/loop/b"),
            ("/root", "link/../nonutf8_dir/out.o", "/root/real/nonutf8_dir/out.o"),
            ("/root", "link/../empty_link/out.o", "/root/real/empty_link/out.o"),
            ("/root", "/..", "/"),
            ("/root", "", "/root"),
            ("/cs", "/cs/to_ci/../new_out", "/ci/new_out"),
            ("/ci", "/ci/to_cs/../new_out", "/cs/new_out"),
            ("/cs", "/cs/missing/../to_ci/../new_out", "/ci/new_out"),
        ]
        for cwd, raw, want in cases:
            got = n11.normalize_symlink_aware_path(cwd, raw, read_link=fake_read_link)
            self.assertEqual(got, want, msg=f"cwd={cwd!r} raw={raw!r}")

        # Linear hop-count behavior on deep missing dotdot chain.
        calls = 0

        def counting_rl(p: str) -> str | None:
            nonlocal calls
            calls += 1
            return None

        deep = "/tmp/" + ("a/" * 40) + "../" + ("b/" * 40) + "out.json"
        want_deep = "/tmp/" + ("a/" * 39) + ("b/" * 40) + "out.json"
        self.assertEqual(
            n11.normalize_symlink_aware_path("/tmp", deep, read_link=counting_rl),
            want_deep,
        )
        self.assertLessEqual(calls, 100)

        # Hop limit stops symlink chain safely instead of looping.
        chain = {f"/s{i}": f"/s{i + 1}" for i in range(10)}
        got_cap = n11.normalize_symlink_aware_path("/", "/s0/x", read_link=chain.get, max_hops=3)
        self.assertEqual(got_cap, "/s3/x")

        # NUL byte rejected in path and symlink target.
        with self.assertRaises(ValueError):
            n11.normalize_symlink_aware_path("/root", "bad\x00path", read_link=fake_read_link)
        with self.assertRaises(ValueError):
            n11.normalize_symlink_aware_path("/root", "evil", read_link=lambda _: "ok\x00bad")

    def test_15546_anchor_path_key_case_and_hex_arg_parser(self) -> None:
        cases = [
            ("windows", "C:\\Work", "C:Foo.o", "fold_ascii", "c:\\work\\foo.o"),
            ("windows", "C:\\Work", "c:Foo.o", "sensitive", "C:\\Work\\Foo.o"),
            ("windows", "C:\\Work", "C:", "fold_ascii", "c:\\work"),
            ("windows", "C:\\Work", "\\Foo.o", "fold_ascii", "c:\\foo.o"),
            ("windows", "C:\\Work", "/Foo.o", "fold_ascii", "c:\\foo.o"),
            ("windows", "C:\\Work", "C:\\Foo.o", "fold_ascii", "c:\\foo.o"),
            ("windows", "C:\\Work", "D:Foo.o", "fold_ascii", "d:foo.o"),
            ("windows", "C:\\Work", "", "fold_ascii", "c:\\work"),
            ("windows", "", "C:Foo.o", "fold_ascii", "c:foo.o"),
            ("windows", "", "\\Foo.o", "fold_ascii", "\\foo.o"),
            ("windows", "", "", "fold_ascii", "."),
            ("posix", "/work", "C:foo.o", "sensitive", "/work/C:foo.o"),
            ("posix", "/work", "/abs/a.o", "sensitive", "/abs/a.o"),
            ("posix", "/work", "", "sensitive", "/work"),
            ("posix", "", "./a.o", "sensitive", "a.o"),
            ("posix", "", "", "sensitive", "."),
        ]
        for flavor, cwd, raw, mode, want in cases:
            self.assertEqual(n11.path_key_case(flavor, cwd, raw, mode), want, msg=(flavor, cwd, raw, mode))

        self.assertEqual(n11.parse_arg_u64("0x1a"), 26)
        self.assertEqual(n11.parse_arg_u64("0X0"), 0)
        self.assertEqual(n11.parse_arg_u64("0xFf"), 255)
        self.assertEqual(n11.parse_arg_u64("42"), 42)
        self.assertEqual(n11.parse_arg_u64("-1"), (1 << 64) - 1)

        for bad in ("0x+1", "0X+0", "0x+", "0x", "0X", "0x-1", "0xzz", "0x1_0", "0x1" + ("0" * 16), "", " "):
            with self.assertRaises(ValueError, msg=repr(bad)):
                n11.parse_arg_u64(bad)

    def test_15517_gnu_ar_cumulative_name_scan_cap(self) -> None:
        buf = bytearray(n11.AR_MAGIC)
        _push_ar_member(buf, b"//", b"abcdef.o/\n")
        _push_ar_member(buf, b"/0", b"1")
        _push_ar_member(buf, b"/0", b"2")
        _push_ar_member(buf, b"/0", b"3")
        raw = bytes(buf)

        ok = n11.validate_gnu_ar_name_scan(raw, max_index_bytes=n11.AR_MAX_INDEX_BYTES, max_name_scan=30)
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["member_names"], ["abcdef.o", "abcdef.o", "abcdef.o"])
        self.assertEqual(ok["scanned_bytes"], 30)

        for tight in (29, 20, 0):
            with self.assertRaises(n11.GnuArError) as ctx:
                n11.validate_gnu_ar_name_scan(raw, max_name_scan=tight)
            self.assertEqual(ctx.exception.kind, "LimitExceeded")

        # Missing '//' string table fails with BadName.
        no_str = bytearray(n11.AR_MAGIC)
        _push_ar_member(no_str, b"/", b"\x00\x00\x00\x00")
        _push_ar_member(no_str, b"/0", b"ok")
        with self.assertRaises(n11.GnuArError) as ctx:
            n11.validate_gnu_ar_name_scan(bytes(no_str))
        self.assertEqual(ctx.exception.kind, "BadName")

        # Duplicate '//' fails with DuplicateSpecial.
        dup = bytearray(n11.AR_MAGIC)
        _push_ar_member(dup, b"//", b"a.o/\n")
        _push_ar_member(dup, b"//", b"b.o/\n")
        with self.assertRaises(n11.GnuArError) as ctx:
            n11.validate_gnu_ar_name_scan(bytes(dup))
        self.assertEqual(ctx.exception.kind, "DuplicateSpecial")

        # Unterminated extended name fails with BadName.
        unterm = bytearray(n11.AR_MAGIC)
        _push_ar_member(unterm, b"//", b"abcdef.o/")
        _push_ar_member(unterm, b"/0", b"x")
        with self.assertRaises(n11.GnuArError) as ctx:
            n11.validate_gnu_ar_name_scan(bytes(unterm))
        self.assertEqual(ctx.exception.kind, "BadName")

        # Thin archive & bad magic rejected.
        with self.assertRaises(n11.GnuArError) as ctx:
            n11.validate_gnu_ar_name_scan(n11.AR_THIN_MAGIC + b"rest")
        self.assertEqual(ctx.exception.kind, "ThinUnsupported")
        with self.assertRaises(n11.GnuArError) as ctx:
            n11.validate_gnu_ar_name_scan(b"not-an-archive")
        self.assertEqual(ctx.exception.kind, "BadMagic")

    def test_15516_elf64_section_cap_and_comdat_signatures(self) -> None:
        ok = n11.validate_elf64_sections_and_comdat(65274, emit_addrsig=False)
        self.assertEqual(ok["total_shnum"], 65279)

        with self.assertRaisesRegex(ValueError, "too many ELF sections"):
            n11.validate_elf64_sections_and_comdat(65275, emit_addrsig=False)
        with self.assertRaisesRegex(ValueError, "too many ELF sections"):
            n11.validate_elf64_sections_and_comdat(65280, comdat_names=[""])

        for bad_comdat in ("", "\x01", "a\x00b"):
            with self.assertRaises(ValueError):
                n11.validate_elf64_sections_and_comdat(1, comdat_names=[bad_comdat])

        # Skips Section symbols and synthesizes NoType when only Section symbols match.
        res = n11.validate_elf64_sections_and_comdat(
            3,
            comdat_names=["g_loc", "g_only_sec"],
            emit_addrsig=False,
            symbols=[
                {"name": "g_loc", "kind": "Section"},
                {"name": "g_loc", "kind": "Func"},
                {"name": "g_only_sec", "kind": "Section"},
            ],
        )
        self.assertEqual(res["resolved_signatures"]["g_loc"], {"index": 1, "synthesized": False, "kind": "Func"})
        self.assertEqual(
            res["resolved_signatures"]["g_only_sec"],
            {"index": 3, "synthesized": True, "kind": "NoType"},
        )

    def test_15504_15547_linker_atom_symbol_headroom(self) -> None:
        # Ingest headroom guards lowered limits without underflow.
        with self.assertRaisesRegex(ValueError, "total atom count exceeds limit"):
            n11.check_ingest_headroom(1, 0, 0, kind="atom")
        with self.assertRaisesRegex(ValueError, "total symbol count exceeds limit"):
            n11.check_ingest_headroom(1, 1, 1, kind="symbol")
        self.assertTrue(n11.check_ingest_headroom(1, 0, 1, kind="atom")["ok"])
        with self.assertRaises(ValueError):
            n11.check_ingest_headroom(n11.LINKER_NIL_U32 - 1, 1, n11.U64_MAX, kind="atom")

        self.assertFalse(n11.check_materialize_common_headroom(1, 0))
        self.assertFalse(n11.check_materialize_common_headroom(1, 1))
        self.assertTrue(n11.check_materialize_common_headroom(1, 2))
        self.assertFalse(n11.check_materialize_common_headroom(n11.LINKER_NIL_U32, n11.U64_MAX))

        # merge_has_atom_room exact upstream boundary cases.
        nil_u = n11.LINKER_NIL_U32
        u64_max = n11.U64_MAX
        self.assertFalse(n11.merge_has_atom_room(2, 0, 0))
        self.assertFalse(n11.merge_has_atom_room(2, 0, 2))
        self.assertTrue(n11.merge_has_atom_room(2, 0, 3))
        self.assertFalse(n11.merge_has_atom_room(2, 1, 3))
        self.assertTrue(n11.merge_has_atom_room(nil_u - 1, 0, u64_max))
        self.assertFalse(n11.merge_has_atom_room(nil_u - 1, 1, u64_max))
        self.assertFalse(n11.merge_has_atom_room(nil_u, 0, u64_max))
        self.assertTrue(n11.merge_has_atom_room(0, nil_u - 1, u64_max))
        self.assertFalse(n11.merge_has_atom_room(0, nil_u, u64_max))
        self.assertFalse(n11.merge_has_atom_room(u64_max, 0, u64_max))
        self.assertFalse(n11.merge_has_atom_room(1, u64_max, u64_max))
        self.assertFalse(n11.merge_has_atom_room(u64_max, u64_max, u64_max))

    def test_15539_math_no_errno_sqrt_guard_and_fold(self) -> None:
        base_f64 = dict(
            math_no_errno=True,
            callee_name="sqrt",
            arg_type="f64",
            ret_type="f64",
            callee_param_types=("f64",),
            callee_ret_types=("f64",),
        )
        self.assertTrue(n11.can_fold_sqrt_call(**base_f64))
        self.assertEqual(n11.fold_sqrt_const(9.0, **base_f64), 3.0)

        base_f32 = dict(
            math_no_errno=True,
            callee_name="sqrtf",
            arg_type="f32",
            ret_type="f32",
            callee_param_types=("f32",),
            callee_ret_types=("f32",),
        )
        self.assertTrue(n11.can_fold_sqrt_call(**base_f32))
        expected_f32 = struct.unpack("<f", struct.pack("<f", math.sqrt(2.0)))[0]
        self.assertEqual(n11.fold_sqrt_const(2.0, **base_f32), expected_f32)

        # Negative controls mirroring #15539 import_tests.blood.
        for override in (
            {"math_no_errno": False},
            {"is_musttail": True},
            {"is_convergent_call": True},
            {"is_variadic_call": True},
            {"calling_conv": "fastcc"},
            {"callee_is_user_declared": False},
            {"callee_linkage": "ExternWeak"},
            {"callee_has_body": True},
            {"callee_is_convergent": True},
            {"callee_cc": "fastcc"},
            {"callee_variadic": True},
            {"callee_param_types": ("i64",)},
            {"callee_ret_types": ("f32",)},
            {"arg_type": "i64"},
            {"is_scalar_arg": False},
            {"arg_count": 2},
            {"callee_name": "sqrtf"},
        ):
            cfg = {**base_f64, **override}
            self.assertFalse(n11.can_fold_sqrt_call(**cfg), msg=repr(override))
            self.assertIsNone(n11.fold_sqrt_const(4.0, **cfg), msg=repr(override))

        for bad_val in (-1.0, math.nan, math.inf, True):
            self.assertIsNone(n11.fold_sqrt_const(bad_val, **base_f64), msg=repr(bad_val))

    def test_verify_micro_seal_symbols_and_binary_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            clean_syms = td / "clean.syms"
            clean_syms.write_text(
                "0000000000001000 T main\n"
                "0000000000001020 T bv2_compute\n"
                "0000000000001040 T disconnect_stub\n"
                "0000000000001060 T my_connector_helper\n",
                encoding="utf-8",
            )
            ok = n11.verify_micro_seal(clean_syms)
            self.assertTrue(ok["ok"], ok["errors"])
            self.assertFalse(ok["is_binary"])
            self.assertFalse(ok["size_limit_checked"])
            self.assertEqual(ok["forbidden_symbols"], [])

            for sym in (
                "socket",
                "connect",
                "WSAStartup",
                "__imp_WSAStartup",
                "_connect@12",
                "socket@GLIBC_2.2.5",
                "getaddrinfo",
                "WinHttpOpen",
                "reqwest::Client::new",
                "_ZN7reqwest6Client3newE",
            ):
                bad_syms = td / "bad.syms"
                bad_syms.write_text(f"                 U {sym}\n", encoding="utf-8")
                res = n11.verify_micro_seal(bad_syms)
                self.assertFalse(res["ok"], msg=f"expected rejection for {sym!r}")
                self.assertIn(sym, res["forbidden_symbols"])

            # POSIX `nm -P` format lines (symbol name first) also caught accurately.
            posix_syms = td / "posix.syms"
            posix_syms.write_text("f T 0 0\nsocket U 0 0\n", encoding="utf-8")
            res_posix = n11.verify_micro_seal(posix_syms)
            self.assertFalse(res_posix["ok"])
            self.assertIn("socket", res_posix["forbidden_symbols"])

            # Oversized binary (> 3 MiB) rejected even before tool success.
            big_bin = td / "oversized.bin"
            big_bin.write_bytes(b"MZ" + (b"\x00" * n11.MAX_MICRO_BINARY_BYTES))
            res_big = n11.verify_micro_seal(big_bin)
            self.assertFalse(res_big["ok"])
            self.assertTrue(res_big["is_binary"])
            self.assertTrue(res_big["size_limit_checked"])
            self.assertTrue(any("3 MiB" in e for e in res_big["errors"]))

            # Binary with no symbol tool fails closed.
            small_bin = td / "small.elf"
            small_bin.write_bytes(b"\x7fELF" + b"\x00" * 60)
            with mock.patch.object(n11, "_find_symbol_tool", return_value=None):
                res_notool = n11.verify_micro_seal(small_bin)
            self.assertFalse(res_notool["ok"])
            self.assertTrue(any("no symbol inspection tool" in e for e in res_notool["errors"]))

            # Symlink / reparse point rejected (CWE-59).
            fake_st = mock.MagicMock()
            fake_st.st_mode = 0o100644
            fake_st.st_reparse_tag = 0xA0000003
            fake_st.st_file_attributes = 0x0400
            with mock.patch("os.lstat", return_value=fake_st):
                res_sym = n11.verify_micro_seal(clean_syms)
            self.assertFalse(res_sym["ok"])
            self.assertTrue(any("CWE-59" in e for e in res_sym["errors"]))

            # Real compiled C binary verified through host nm/llvm-nm when available.
            cc = shutil.which("clang") or shutil.which("gcc")
            if cc and n11._find_symbol_tool() is not None:
                c_src = td / "micro.c"
                c_obj = td / "micro.o"
                c_src.write_text("int bv2_micro_add(int a, int b) { return a + b; }\n", encoding="utf-8")
                subprocess.check_call([cc, "-c", str(c_src), "-o", str(c_obj)])
                res_obj = n11.verify_micro_seal(c_obj)
                self.assertTrue(res_obj["ok"], res_obj["errors"])
                self.assertTrue(res_obj["is_binary"])
                self.assertTrue(res_obj["size_limit_checked"])
                self.assertIsNotNone(res_obj["symbol_tool"])

                # Compiled object referencing forbidden network symbol fails live nm check.
                net_src = td / "net.c"
                net_obj = td / "net.o"
                net_src.write_text("extern int socket(int, int, int);\nint f(void){return socket(0,0,0);}\n", encoding="utf-8")
                subprocess.check_call([cc, "-c", str(net_src), "-o", str(net_obj)])
                res_net = n11.verify_micro_seal(net_obj)
                self.assertFalse(res_net["ok"])
                self.assertTrue(len(res_net["forbidden_symbols"]) >= 1)

    def test_bv2emit_cli_n11_audit_and_verify_micro_seal(self) -> None:
        proc_audit = subprocess.run(
            [sys.executable, str(BV2EMIT_PY), "--upstream-n11-audit"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_audit.returncode, 0, proc_audit.stderr)
        payload = json.loads(proc_audit.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["total_commits"], 43)
        self.assertEqual(payload["counts"]["ported"], 7)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            good = td / "good.syms"
            good.write_text("0000000000000000 T bv2_entry\n", encoding="utf-8")
            proc_ok = subprocess.run(
                [sys.executable, str(BV2EMIT_PY), "--verify-micro-seal", str(good)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertTrue(json.loads(proc_ok.stdout)["ok"])

            bad = td / "bad.syms"
            bad.write_text("                 U WinHttpOpen\n", encoding="utf-8")
            proc_bad = subprocess.run(
                [sys.executable, str(BV2EMIT_PY), "--verify-micro-seal", str(bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_bad.returncode, 0)
            bad_json = json.loads(proc_bad.stdout)
            self.assertFalse(bad_json["ok"])
            self.assertIn("WinHttpOpen", bad_json["forbidden_symbols"])

            big = td / "big.exe"
            big.write_bytes(b"MZ" + (b"\x00" * n11.MAX_MICRO_BINARY_BYTES))
            proc_big = subprocess.run(
                [sys.executable, str(BV2EMIT_PY), "--verify-micro-seal", str(big)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_big.returncode, 0)
            self.assertFalse(json.loads(proc_big.stdout)["ok"])

        proc_missing = subprocess.run(
            [sys.executable, str(BV2EMIT_PY)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_missing.returncode, 0)


if __name__ == "__main__":
    unittest.main()
