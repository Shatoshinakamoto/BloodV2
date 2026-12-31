#!/usr/bin/env python3
"""Deterministic seeded negative & fuzz suite for BloodV2 (bv2parse + bv2emit).

Seed: random.Random(20261231). Zero external dependencies.
Covers:
  - CWE-78 / CWE-94 shell & code injection payloads in IR fields and `.bv2` source
  - Uppercase / malformed identifiers
  - Non-empty `needs` capabilities (fail-closed)
  - CWE-400 deep nesting (> 32) and collection cardinality caps
  - Out-of-range integers (|n| > 2^52) and boolean-as-int spoofing
  - Invalid MMIO `base`, `size_bytes`, `access`, duplicates, and `.bv2` attributes
  - Invalid `abi` / `profile` values and unknown attributes
  - Entry arity mismatches, duplicate symbols, bad ops/types/expr kinds, unbound vars
  - Keyword collisions across all 12 targets (`base`, `class`, `concept`, `type`, `func`, `def`, `match`)
  - Seeded mutation fuzzing (malformed IR, malformed `.bv2`, valid deterministic ASTs)
"""
from __future__ import annotations

import copy
import hashlib
import json
import random
import unittest
from pathlib import Path
from typing import Any

from bv2emit import IDENT_RE as EMIT_IDENT_RE, LANGS, TARGET_KEYWORDS, emit, validate_ir
from bv2parse import IDENT_RE as PARSE_IDENT_RE, ParseError, parse_bv2

SEED = 20261231
SAMPLE_JSON = Path(__file__).resolve().parents[2] / "examples" / "bv2" / "math_guard.bv2.json"
REQUIRED_KEYWORDS = ("base", "class", "concept", "type", "func", "def", "match")

INJECTION_PAYLOADS = [
    "evil; rm -rf /",
    "$(whoami)",
    "`id`",
    "a && echo pwn",
    "a || true",
    "foo\nbar",
    "foo\r\nbar",
    'a"); system("id");//',
    "x' OR '1'='1",
    "foo/*comment*/bar",
    "foo\x00bar",
    "${7*7}",
    "<script>alert(1)</script>",
    "../etc/passwd",
    "foo|cat",
    "a\t;id",
]

INVALID_IDENTIFIERS = [
    "",
    " ",
    "Foo",
    "ALLCAPS",
    "camelCase",
    "_leading",
    "9digit",
    "a-b",
    "a.b",
    "a b",
    "foo ",
    " foo",
    "αβγ",
    "fn_é",
    "__dunder__",
]


def _base_doc() -> dict[str, Any]:
    return json.loads(SAMPLE_JSON.read_text(encoding="utf-8"))


def _make_nested_expr(depth: int, leaf_var: str = "base") -> dict[str, Any]:
    expr: dict[str, Any] = {"kind": "var", "name": leaf_var}
    for i in range(depth):
        op = ("add", "sub", "mul")[i % 3]
        expr = {"kind": op, "left": expr, "right": {"kind": "int", "value": 1}}
    return expr


def _make_kernel_doc() -> dict[str, Any]:
    return {
        "schema": "bloodv2.ir.v1",
        "module": "kern_fuzz",
        "profile": "freestanding_os",
        "os_meta": {
            "no_std": True,
            "abi": "sysv64",
            "mmio_regions": [
                {"name": "uart0", "base": 0x10000000, "size_bytes": 4096, "access": "rw"}
            ],
        },
        "functions": [
            {
                "name": "reg_off",
                "needs": [],
                "fails": [],
                "params": [{"name": "off", "type": "i64"}],
                "return_type": "i64",
                "requires": [
                    {"op": ">=", "left": {"kind": "var", "name": "off"}, "right": {"kind": "int", "value": 0}}
                ],
                "body": {"kind": "var", "name": "off"},
            }
        ],
        "entry": {"function": "reg_off", "args": [8]},
    }


def _gen_random_expr(rng: random.Random, params: list[str], depth: int) -> dict[str, Any]:
    if depth <= 0 or rng.random() < 0.35:
        if params and rng.random() < 0.6:
            return {"kind": "var", "name": rng.choice(params)}
        return {"kind": "int", "value": rng.randint(-1000, 1000)}
    op = rng.choice(("add", "sub", "mul"))
    return {
        "kind": op,
        "left": _gen_random_expr(rng, params, depth - 1),
        "right": _gen_random_expr(rng, params, depth - 1),
    }


class Bv2FuzzNegativeTest(unittest.TestCase):
    def _assert_validate_rejects(self, doc: dict[str, Any], label: str) -> None:
        with self.assertRaises(ValueError, msg=f"expected validate_ir failure for {label}"):
            validate_ir(doc)

    def _assert_emit_rejects(self, doc: dict[str, Any], lang: str, label: str) -> None:
        with self.assertRaises(ValueError, msg=f"expected emit({lang}) failure for {label}"):
            emit(doc, lang)

    def _assert_parse_rejects(self, src: str, label: str) -> None:
        with self.assertRaises(ParseError, msg=f"expected parse_bv2 failure for {label}"):
            parse_bv2(src)

    def test_shell_and_code_injection_ir_fields(self) -> None:
        cases = 0
        for payload in INJECTION_PAYLOADS:
            # module
            d = _base_doc()
            d["module"] = payload
            self._assert_validate_rejects(d, f"module={payload!r}")
            cases += 1
            # fn.name + entry.function
            d = _base_doc()
            d["functions"][0]["name"] = payload
            d["entry"]["function"] = payload
            self._assert_validate_rejects(d, f"fn={payload!r}")
            cases += 1
            # param.name + var ref
            d = _base_doc()
            d["functions"][0]["params"][0]["name"] = payload
            d["functions"][0]["body"] = {"kind": "var", "name": payload}
            self._assert_validate_rejects(d, f"param={payload!r}")
            cases += 1
            # mmio.name
            d = _make_kernel_doc()
            d["os_meta"]["mmio_regions"][0]["name"] = payload
            self._assert_validate_rejects(d, f"mmio={payload!r}")
            cases += 1
            # raw .bv2 injection
            self._assert_parse_rejects(
                f"module {payload}; fn f(x: i64) -> i64 {{ x }} entry f(1);",
                f"bv2_module={payload!r}",
            )
            cases += 1
        self.assertGreaterEqual(cases, 80)

    def test_uppercase_and_invalid_identifiers(self) -> None:
        for bad in INVALID_IDENTIFIERS:
            d = _base_doc()
            d["module"] = bad
            self._assert_validate_rejects(d, f"bad_module={bad!r}")

            d = _base_doc()
            d["functions"][0]["name"] = bad
            d["entry"]["function"] = bad
            self._assert_validate_rejects(d, f"bad_fn={bad!r}")

            d = _base_doc()
            d["functions"][0]["params"][0]["name"] = bad
            self._assert_validate_rejects(d, f"bad_param={bad!r}")

            if bad not in ("foo ", " foo"):
                self._assert_parse_rejects(
                    f"module m; fn {bad}(x: i64) -> i64 {{ x }} entry f(1);",
                    f"bad_bv2_fn={bad!r}",
                )

    def test_non_empty_and_malformed_needs_fail_closed(self) -> None:
        bad_needs_values: list[Any] = [
            ["net.http"],
            ["fs.read"],
            ["os.mmio", "sys.exec"],
            [""],
            [123],
            None,
            {},
            "net.http",
        ]
        for val in bad_needs_values:
            d = _base_doc()
            d["functions"][0]["needs"] = val
            self._assert_validate_rejects(d, f"needs={val!r}")
            self._assert_emit_rejects(d, "c", f"emit_needs={val!r}")

        for bv2_needs in ("net.http", "fs.read, env.get", "os.mmio", "unsafe.ffi"):
            self._assert_parse_rejects(
                f"module m; fn f(x: i64) -> i64 needs [{bv2_needs}] {{ x }} entry f(1);",
                f"bv2_needs={bv2_needs!r}",
            )

    def test_deep_nesting_exceeds_32_cwe400(self) -> None:
        # Depth 32 must still validate cleanly; 33+ must fail closed.
        ok = _base_doc()
        ok["functions"][0]["body"] = _make_nested_expr(32)
        validate_ir(ok)

        for depth in (33, 34, 48, 64):
            d = _base_doc()
            d["functions"][0]["body"] = _make_nested_expr(depth)
            self._assert_validate_rejects(d, f"body_depth={depth}")

            d_req = _base_doc()
            d_req["functions"][0]["requires"] = [
                {"op": ">=", "left": _make_nested_expr(depth), "right": {"kind": "int", "value": 0}}
            ]
            self._assert_validate_rejects(d_req, f"req_left_depth={depth}")

            d_req_r = _base_doc()
            d_req_r["functions"][0]["requires"] = [
                {"op": "<=", "left": {"kind": "int", "value": 0}, "right": _make_nested_expr(depth)}
            ]
            self._assert_validate_rejects(d_req_r, f"req_right_depth={depth}")

        for parens in (12, 16, 33, 60):
            expr = "(" * parens + "x" + ")" * parens
            self._assert_parse_rejects(
                f"module m; fn f(x: i64) -> i64 {{ {expr} }} entry f(1);",
                f"bv2_parens={parens}",
            )

    def test_out_of_range_integers_and_bools(self) -> None:
        limit = 1 << 52
        # Boundary values must be accepted
        ok = _base_doc()
        ok["functions"][0]["body"] = {"kind": "int", "value": limit}
        ok["entry"]["args"] = [-limit, limit, 0]
        validate_ir(ok)
        self.assertIn(str(limit), emit(ok, "python"))

        bad_ints: list[Any] = [
            True,
            False,
            limit + 1,
            -(limit + 1),
            1 << 63,
            -(1 << 63),
            1 << 128,
            1.5,
            "42",
            None,
        ]
        for bad in bad_ints:
            d = _base_doc()
            d["functions"][0]["body"] = {"kind": "int", "value": bad}
            self._assert_validate_rejects(d, f"expr_int={bad!r}")

            d = _base_doc()
            d["entry"]["args"] = [bad, 1, 1]
            self._assert_validate_rejects(d, f"entry_arg={bad!r}")

        for lit in (str(limit + 1), str(-(limit + 1)), "0x20000000000000", "999999999999999999999"):
            self._assert_parse_rejects(
                f"module m; fn f(x: i64) -> i64 {{ {lit} }} entry f(1);",
                f"bv2_lit={lit}",
            )

    def test_invalid_mmio_bounds_abi_and_profile(self) -> None:
        for bad_base in (-1, -4096, True, False, "0x1000", 1.0, None):
            d = _make_kernel_doc()
            d["os_meta"]["mmio_regions"][0]["base"] = bad_base
            self._assert_validate_rejects(d, f"mmio.base={bad_base!r}")

        for bad_size in (0, -1, 1073741825, True, False, "4096", None):
            d = _make_kernel_doc()
            d["os_meta"]["mmio_regions"][0]["size_bytes"] = bad_size
            self._assert_validate_rejects(d, f"mmio.size_bytes={bad_size!r}")

        for bad_access in ("rwx", "x", "RO", "RW", "", None, 123, "rw; rm"):
            d = _make_kernel_doc()
            d["os_meta"]["mmio_regions"][0]["access"] = bad_access
            self._assert_validate_rejects(d, f"mmio.access={bad_access!r}")

        # Duplicate MMIO region names and >16 regions
        dup = _make_kernel_doc()
        dup["os_meta"]["mmio_regions"].append(copy.deepcopy(dup["os_meta"]["mmio_regions"][0]))
        self._assert_validate_rejects(dup, "duplicate_mmio")

        too_many = _make_kernel_doc()
        too_many["os_meta"]["mmio_regions"] = [
            {"name": f"reg{i}", "base": 0x1000 * i, "size_bytes": 64, "access": "rw"} for i in range(17)
        ]
        self._assert_validate_rejects(too_many, "17_mmio_regions")

        # Non-bool no_std, non-dict os_meta, non-list mmio_regions
        for bad_no_std in (1, 0, "true", None):
            d = _make_kernel_doc()
            d["os_meta"]["no_std"] = bad_no_std
            self._assert_validate_rejects(d, f"no_std={bad_no_std!r}")

        d = _make_kernel_doc()
        d["os_meta"] = ["invalid"]
        self._assert_validate_rejects(d, "os_meta_list")

        d = _make_kernel_doc()
        d["os_meta"]["mmio_regions"] = {"name": "uart0"}
        self._assert_validate_rejects(d, "mmio_regions_dict")

        for bad_abi in ("x86_64", "win64", "fastcall", "SYSV64", "arm64", "", None, 42):
            d = _make_kernel_doc()
            d["os_meta"]["abi"] = bad_abi
            self._assert_validate_rejects(d, f"abi={bad_abi!r}")
            if isinstance(bad_abi, str) and bad_abi:
                self._assert_parse_rejects(
                    f"module m; #[abi({bad_abi})] fn f(x: i64) -> i64 {{ x }} entry f(1);",
                    f"bv2_abi={bad_abi!r}",
                )

        for bad_prof in ("kernel", "ring0", "bare_metal", "HOSTED", "", None, 123):
            d = _make_kernel_doc()
            d["profile"] = bad_prof
            self._assert_validate_rejects(d, f"profile={bad_prof!r}")
            if isinstance(bad_prof, str) and bad_prof:
                self._assert_parse_rejects(
                    f"module m; #[profile({bad_prof})] fn f(x: i64) -> i64 {{ x }} entry f(1);",
                    f"bv2_profile={bad_prof!r}",
                )

        # .bv2 MMIO attribute validation
        for attr in (
            "#[mmio(name = u0, base = -1, size_bytes = 4, access = ro)]",
            "#[mmio(name = u0, base = 0x1000, size_bytes = 0, access = ro)]",
            "#[mmio(name = u0, base = 0x1000, size_bytes = 1073741825, access = ro)]",
            "#[mmio(name = u0, base = 0x1000, size_bytes = 4, access = rwx)]",
            "#[mmio(name = u0, base = 0x1000, size_bytes = 4)]",
            "#[mmio(name = u0, base = 0x1000, size_bytes = 4, access = ro, extra = 1)]",
            "#[unsafe_asm]",
        ):
            self._assert_parse_rejects(
                f"module m; {attr} fn f(x: i64) -> i64 {{ x }} entry f(1);",
                f"bv2_attr={attr}",
            )

    def test_arity_schema_types_ops_and_bounds(self) -> None:
        # Entry arity mismatches
        for args in ([], [1], [1, 2], [1, 2, 3, 4], [1] * 17):
            d = _base_doc()
            d["entry"]["args"] = args
            self._assert_validate_rejects(d, f"arity={len(args)}")

        # Unknown entry function / malformed entry
        d = _base_doc()
        d["entry"]["function"] = "missing_fn"
        self._assert_validate_rejects(d, "missing_entry_fn")
        d = _base_doc()
        d["entry"] = "weighted_score()"
        self._assert_validate_rejects(d, "entry_str")
        d = _base_doc()
        d["entry"]["args"] = (1, 2, 3)  # tuple, not list
        self._assert_validate_rejects(d, "entry_args_tuple")

        # Schema, function count, duplicates, types, fails, ops, expr kinds, unbound var
        d = _base_doc()
        d["schema"] = "bloodv2.ir.v99"
        self._assert_validate_rejects(d, "bad_schema")

        d = _base_doc()
        d["functions"] = []
        self._assert_validate_rejects(d, "empty_functions")

        d = _base_doc()
        d["functions"] = [copy.deepcopy(d["functions"][0]) | {"name": f"f{i}"} for i in range(65)]
        d["entry"] = {"function": "f0", "args": [1, 2, 3]}
        self._assert_validate_rejects(d, "65_functions")

        d = _base_doc()
        d["functions"].append(copy.deepcopy(d["functions"][0]))
        self._assert_validate_rejects(d, "dup_function")

        d = _base_doc()
        d["functions"][0]["params"] = [{"name": "a", "type": "i64"}, {"name": "a", "type": "i64"}]
        d["entry"]["args"] = [1, 2]
        self._assert_validate_rejects(d, "dup_param")

        d = _base_doc()
        d["functions"][0]["params"] = [{"name": f"p{i}", "type": "i64"} for i in range(17)]
        d["entry"]["args"] = list(range(17))
        self._assert_validate_rejects(d, "17_params")

        for bad_type in ("i32", "u64", "f64", "str", "any", None):
            d = _base_doc()
            d["functions"][0]["params"][0]["type"] = bad_type
            self._assert_validate_rejects(d, f"param_type={bad_type!r}")
            d = _base_doc()
            d["functions"][0]["return_type"] = bad_type
            self._assert_validate_rejects(d, f"return_type={bad_type!r}")

        d = _base_doc()
        d["functions"][0]["fails"] = "io_err"
        self._assert_validate_rejects(d, "fails_str")

        for bad_op in ("=", "===", "&&", "||", "in", "like", None):
            d = _base_doc()
            d["functions"][0]["requires"] = [
                {"op": bad_op, "left": {"kind": "int", "value": 1}, "right": {"kind": "int", "value": 1}}
            ]
            self._assert_validate_rejects(d, f"requires_op={bad_op!r}")

        for bad_kind in ("div", "mod", "call", "raw", "exec", "asm", None):
            d = _base_doc()
            d["functions"][0]["body"] = {"kind": bad_kind, "value": 1}
            self._assert_validate_rejects(d, f"expr_kind={bad_kind!r}")

        d = _base_doc()
        d["functions"][0]["body"] = {"kind": "var", "name": "ghost_var"}
        self._assert_validate_rejects(d, "unbound_var")

        d = _base_doc()
        d["functions"][0]["body"] = "1 + 2"
        self._assert_validate_rejects(d, "expr_str")

        with self.assertRaises(ValueError):
            emit(_base_doc(), "brainfuck")

    def test_keyword_collisions_all_12_targets(self) -> None:
        # Must cover required keywords plus a cross-target extra set.
        keywords = (*REQUIRED_KEYWORDS, "export", "inline", "namespace", "union", "alias")
        for kw in keywords:
            src = (
                f"module kw_mod_{kw};\n"
                f"fn use_{kw}({kw}: i64, acc: i64) -> i64\n"
                f"    needs [] fails [] requires({kw} >= 0)\n"
                f"{{ {kw} + acc }}\n"
                f"entry use_{kw}(7, 35);\n"
            )
            doc = parse_bv2(src)
            validate_ir(doc)
            for lang in LANGS:
                code = emit(doc, lang)
                if kw in TARGET_KEYWORDS.get(lang, set()):
                    self.assertIn(f"bv2_{kw}", code, msg=f"keyword {kw!r} not mangled for {lang}")
                expected_fn = (
                    "".join(part.capitalize() for part in f"use_{kw}".split("_"))
                    if lang == "csharp"
                    else f"use_{kw}"
                )
                self.assertIn(expected_fn, code)

    def test_seeded_fuzz_mutations_and_determinism(self) -> None:
        rng = random.Random(SEED)

        # 1) 60 deterministic malformed IR mutations must all raise ValueError
        mutators = (
            lambda d: d.__setitem__("module", rng.choice(INJECTION_PAYLOADS + INVALID_IDENTIFIERS)),
            lambda d: d.__setitem__("schema", f"bloodv2.ir.v{rng.randint(2, 99)}"),
            lambda d: d.__setitem__("profile", f"prof_{rng.randint(0, 99)}"),
            lambda d: d["functions"][0].__setitem__("needs", [f"cap_{rng.randint(0, 99)}"]),
            lambda d: d["functions"][0].__setitem__("return_type", "u64"),
            lambda d: d["functions"][0].__setitem__("body", _make_nested_expr(rng.randint(33, 55))),
            lambda d: d["functions"][0].__setitem__("body", {"kind": "int", "value": (1 << 52) + rng.randint(1, 999)}),
            lambda d: d["functions"][0].__setitem__("body", {"kind": "int", "value": rng.choice([True, False])}),
            lambda d: d["functions"][0].__setitem__("body", {"kind": "var", "name": f"missing_{rng.randint(0, 99)}"}),
            lambda d: d["entry"].__setitem__("args", [rng.randint(0, 9) for _ in range(rng.choice([0, 1, 2, 4, 5]))]),
            lambda d: d["entry"].__setitem__("args", [rng.choice([True, False]), 1, 2]),
            lambda d: d.setdefault("os_meta", {}).__setitem__("abi", f"abi_{rng.randint(0, 99)}"),
            lambda d: d.setdefault("os_meta", {}).__setitem__(
                "mmio_regions",
                [{"name": "m0", "base": -rng.randint(1, 999), "size_bytes": 16, "access": "rw"}],
            ),
            lambda d: d.setdefault("os_meta", {}).__setitem__(
                "mmio_regions",
                [{"name": "m0", "base": 0, "size_bytes": rng.choice([0, -5, 1073741825]), "access": "rw"}],
            ),
            lambda d: d.setdefault("os_meta", {}).__setitem__(
                "mmio_regions",
                [{"name": "m0", "base": 0, "size_bytes": 16, "access": f"bad_{rng.randint(0, 9)}"}],
            ),
        )
        for i in range(60):
            doc = _base_doc()
            rng.choice(mutators)(doc)
            self._assert_validate_rejects(doc, f"fuzz_mut_{i}")

        # 2) 30 deterministic malformed `.bv2` strings must raise ParseError
        bad_bv2_tokens = [
            "module",
            ";",
            "#[bad]",
            "fn F(x: i64) -> i64 { x }",
            "needs [fs.write]",
            "entry f(1, 2);",
            "0x20000000000000",
            "$()",
            "`id`",
            "(",
            ")",
            "{",
            "}",
            "/*x*/",
            "1.5",
        ]
        for i in range(30):
            frag = " ".join(rng.choices(bad_bv2_tokens, k=rng.randint(1, 6)))
            self._assert_parse_rejects(frag, f"fuzz_bv2_{i}")

        # 3) 40 deterministic valid random programs must emit identically (SHA-256) on all 12 targets
        kw_pool = [*REQUIRED_KEYWORDS, "alpha", "beta", "gamma", "limit", "val"]
        for i in range(40):
            n_params = rng.randint(1, 5)
            pnames = rng.sample(kw_pool, k=n_params)
            doc = {
                "schema": "bloodv2.ir.v1",
                "module": f"fuzz_ok_{i}",
                "functions": [
                    {
                        "name": f"compute_{i}",
                        "needs": [],
                        "fails": [],
                        "params": [{"name": pn, "type": "i64"} for pn in pnames],
                        "return_type": "i64",
                        "requires": [
                            {
                                "op": rng.choice(["==", "!=", "<", "<=", ">", ">="]),
                                "left": _gen_random_expr(rng, pnames, 2),
                                "right": _gen_random_expr(rng, pnames, 2),
                            }
                        ],
                        "body": _gen_random_expr(rng, pnames, rng.randint(1, 4)),
                    }
                ],
                "entry": {
                    "function": f"compute_{i}",
                    "args": [rng.randint(-500, 500) for _ in range(n_params)],
                },
            }
            validate_ir(doc)
            for lang in LANGS:
                out_a = emit(doc, lang)
                out_b = emit(doc, lang)
                self.assertEqual(
                    hashlib.sha256(out_a.encode("utf-8")).hexdigest(),
                    hashlib.sha256(out_b.encode("utf-8")).hexdigest(),
                    msg=f"non-deterministic emit for fuzz_ok_{i}/{lang}",
                )
                self.assertNotIn("\x00", out_a)


    def test_trailing_newline_rejected_cwe93(self) -> None:
        for bad in ("abc\n", "abc\r", "abc\r\n", "ok_mod\n"):
            self.assertIsNone(EMIT_IDENT_RE.match(bad), msg=f"bv2emit IDENT_RE.match accepted {bad!r}")
            self.assertIsNone(EMIT_IDENT_RE.fullmatch(bad), msg=f"bv2emit IDENT_RE.fullmatch accepted {bad!r}")
            self.assertIsNone(PARSE_IDENT_RE.match(bad), msg=f"bv2parse IDENT_RE.match accepted {bad!r}")
            self.assertIsNone(PARSE_IDENT_RE.fullmatch(bad), msg=f"bv2parse IDENT_RE.fullmatch accepted {bad!r}")

            d = _base_doc()
            d["module"] = bad
            self._assert_validate_rejects(d, f"module={bad!r}")

            d = _base_doc()
            d["functions"][0]["name"] = bad
            d["entry"]["function"] = bad
            self._assert_validate_rejects(d, f"fn={bad!r}")

            d = _base_doc()
            d["functions"][0]["params"][0]["name"] = bad
            self._assert_validate_rejects(d, f"param={bad!r}")

            d = _make_kernel_doc()
            d["os_meta"]["mmio_regions"][0]["name"] = bad
            self._assert_validate_rejects(d, f"mmio={bad!r}")

    def test_malformed_non_dict_entries_raise_value_error(self) -> None:
        d = _base_doc()
        d["functions"] = ["not_a_dict"]
        self._assert_validate_rejects(d, "functions_not_a_dict")

        d = _base_doc()
        d["functions"][0]["params"] = ["not_a_dict"]
        self._assert_validate_rejects(d, "params_not_a_dict")

        d = _base_doc()
        d["functions"][0]["requires"] = ["not_a_dict"]
        self._assert_validate_rejects(d, "requires_not_a_dict")

        d = _base_doc()
        d["functions"][0]["requires"] = "not_a_list"
        self._assert_validate_rejects(d, "requires_not_a_list")


if __name__ == "__main__":
    unittest.main()
