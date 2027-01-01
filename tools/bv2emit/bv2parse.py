#!/usr/bin/env python3
"""BloodV2 v0.2 zero-dependency `.bv2` source subset parser -> BV2-IR v1 JSON.

Supported subset (explicitly honest, pure arithmetic + guards + OS metadata):
  module <ident>;
  #[profile(hosted | freestanding_os)]
  #[no_std]
  #[abi(c | sysv64 | aapcs64 | riscv64)]
  #[mmio(name = <ident>, base = 0x..., size_bytes = <int>, access = ro|wo|rw)]
  fn <ident>(<param>: i64, ...) -> i64 needs [] fails [] requires(<expr> <op> <expr>) { <expr> }
  entry <ident>(<int>, ...);

Security controls:
  - Fail-closed on non-empty `needs` capabilities in pure v0.2 subset.
  - Strict identifier allow-list (^[a-z][a-z0-9_]*\\Z, fullmatch) prevents injection and newline smuggling (CWE-94/CWE-78/CWE-93).
  - Bounded recursion depth (32) and MMIO size_bytes (1..1 GiB).
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*\Z")
TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
    |(?P<COMMENT>//[^\n]*)
    |(?P<OP>==|!=|<=|>=|->|[+\-*(){}<>,;:\[\]=#])
    |(?P<HEX>0x[0-9a-fA-F]+)
    |(?P<INT>-?[0-9]+)
    |(?P<IDENT>[A-Za-z_][A-Za-z0-9_.]*)
    """,
    re.VERBOSE,
)
MAX_DEPTH = 32
VALID_PROFILES = {"hosted", "freestanding_os"}
VALID_ABIS = {"c", "sysv64", "aapcs64", "riscv64"}
VALID_MMIO_ACCESS = {"ro", "wo", "rw"}
CMP_OPS = {"==", "!=", "<", "<=", ">", ">="}


class ParseError(ValueError):
    """Raised when `.bv2` source violates the v0.2 grammar or safety bounds."""


def _tokenize(src: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(src):
        m = TOKEN_RE.match(src, pos)
        if not m:
            snippet = src[pos : pos + 20]
            raise ParseError(f"unexpected character sequence at offset {pos}: {snippet!r}")
        kind = m.lastgroup
        assert kind is not None
        if kind not in ("WS", "COMMENT"):
            tokens.append((kind, m.group()))
        pos = m.end()
    return tokens


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.i = 0

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def next(self) -> tuple[str, str]:
        tok = self.peek()
        if tok is None:
            raise ParseError("unexpected end of input")
        self.i += 1
        return tok

    def expect_op(self, sym: str) -> None:
        kind, val = self.next()
        if kind != "OP" or val != sym:
            raise ParseError(f"expected {sym!r}, got {val!r}")

    def expect_kw(self, kw: str) -> None:
        kind, val = self.next()
        if kind != "IDENT" or val != kw:
            raise ParseError(f"expected keyword {kw!r}, got {val!r}")

    def expect_ident(self, label: str) -> str:
        kind, val = self.next()
        if kind != "IDENT" or not IDENT_RE.fullmatch(val):
            raise ParseError(f"invalid {label} identifier: {val!r}")
        return val

    def parse_int(self) -> int:
        kind, val = self.next()
        if kind == "HEX":
            return int(val, 16)
        if kind == "INT":
            n = int(val, 10)
            return n
        raise ParseError(f"expected integer literal, got {val!r}")

    def parse_string_list(self) -> list[str]:
        self.expect_op("[")
        items: list[str] = []
        tok = self.peek()
        if tok == ("OP", "]"):
            self.next()
            return items
        while True:
            kind, val = self.next()
            if kind != "IDENT":
                raise ParseError(f"expected capability/error identifier, got {val!r}")
            items.append(val)
            sep = self.peek()
            if sep == ("OP", ","):
                self.next()
                continue
            self.expect_op("]")
            break
        return items

    def parse_expr(self, depth: int = 0) -> dict[str, Any]:
        if depth > MAX_DEPTH:
            raise ParseError("expression nesting exceeds max depth 32")
        node = self._parse_term(depth + 1)
        while True:
            tok = self.peek()
            if tok and tok[0] == "OP" and tok[1] in ("+", "-"):
                self.next()
                right = self._parse_term(depth + 1)
                node = {"kind": "add" if tok[1] == "+" else "sub", "left": node, "right": right}
            else:
                break
        return node

    def _parse_term(self, depth: int) -> dict[str, Any]:
        if depth > MAX_DEPTH:
            raise ParseError("expression nesting exceeds max depth 32")
        node = self._parse_atom(depth + 1)
        while True:
            tok = self.peek()
            if tok and tok[0] == "OP" and tok[1] == "*":
                self.next()
                right = self._parse_atom(depth + 1)
                node = {"kind": "mul", "left": node, "right": right}
            else:
                break
        return node

    def _parse_atom(self, depth: int) -> dict[str, Any]:
        if depth > MAX_DEPTH:
            raise ParseError("expression nesting exceeds max depth 32")
        tok = self.peek()
        if tok is None:
            raise ParseError("expected expression")
        if tok == ("OP", "("):
            self.next()
            node = self.parse_expr(depth + 1)
            self.expect_op(")")
            return node
        kind, val = self.next()
        if kind == "INT":
            n = int(val, 10)
            if abs(n) > (1 << 52):
                raise ParseError(f"integer literal out of safe range: {n}")
            return {"kind": "int", "value": n}
        if kind == "HEX":
            n = int(val, 16)
            if abs(n) > (1 << 52):
                raise ParseError(f"hex literal out of safe range: {val}")
            return {"kind": "int", "value": n}
        if kind == "IDENT":
            if not IDENT_RE.fullmatch(val):
                raise ParseError(f"invalid variable identifier: {val!r}")
            return {"kind": "var", "name": val}
        raise ParseError(f"unexpected token in expression: {val!r}")

    def parse_module(self) -> dict[str, Any]:
        self.expect_kw("module")
        mod_name = self.expect_ident("module")
        self.expect_op(";")

        profile = "hosted"
        os_meta: dict[str, Any] = {}
        mmio_regions: list[dict[str, Any]] = []
        functions: list[dict[str, Any]] = []
        entry: dict[str, Any] | None = None

        while self.peek() is not None:
            tok = self.peek()
            if tok == ("OP", "#"):
                self.next()
                self.expect_op("[")
                attr = self.expect_ident("attribute")
                if attr == "no_std":
                    os_meta["no_std"] = True
                elif attr == "profile":
                    self.expect_op("(")
                    pval = self.expect_ident("profile")
                    if pval not in VALID_PROFILES:
                        raise ParseError(f"unsupported profile: {pval!r}")
                    profile = pval
                    self.expect_op(")")
                elif attr == "abi":
                    self.expect_op("(")
                    aval = self.expect_ident("abi")
                    if aval not in VALID_ABIS:
                        raise ParseError(f"unsupported abi: {aval!r}")
                    os_meta["abi"] = aval
                    self.expect_op(")")
                elif attr == "mmio":
                    self.expect_op("(")
                    kv: dict[str, Any] = {}
                    while True:
                        k = self.expect_ident("mmio key")
                        self.expect_op("=")
                        if k in ("base", "size_bytes"):
                            kv[k] = self.parse_int()
                        elif k in ("name", "access"):
                            kv[k] = self.expect_ident(f"mmio {k}")
                        else:
                            raise ParseError(f"unknown mmio attribute key: {k!r}")
                        if self.peek() == ("OP", ","):
                            self.next()
                            continue
                        break
                    self.expect_op(")")
                    if set(kv.keys()) != {"name", "base", "size_bytes", "access"}:
                        raise ParseError("mmio attribute requires name, base, size_bytes, access")
                    if kv["access"] not in VALID_MMIO_ACCESS:
                        raise ParseError(f"invalid mmio access: {kv['access']!r}")
                    if kv["base"] < 0 or not (1 <= kv["size_bytes"] <= 1073741824):
                        raise ParseError("mmio base must be >= 0 and size_bytes in 1..1GiB")
                    mmio_regions.append(kv)
                else:
                    raise ParseError(f"unsupported attribute: {attr!r}")
                self.expect_op("]")
            elif tok == ("IDENT", "fn"):
                fn_doc = self._parse_fn()
                if any(existing["name"] == fn_doc["name"] for existing in functions):
                    raise ParseError(f"duplicate function declaration: {fn_doc['name']!r}")
                functions.append(fn_doc)
            elif tok == ("IDENT", "entry"):
                if entry is not None:
                    raise ParseError("duplicate entry declaration")
                self.next()
                efn = self.expect_ident("entry.function")
                self.expect_op("(")
                args: list[int] = []
                if self.peek() != ("OP", ")"):
                    while True:
                        args.append(self.parse_int())
                        if self.peek() == ("OP", ","):
                            self.next()
                            continue
                        break
                self.expect_op(")")
                self.expect_op(";")
                entry = {"function": efn, "args": args}
            else:
                raise ParseError(f"unexpected top-level token: {tok!r}")

        if not functions:
            raise ParseError("module must declare at least one fn")
        if entry is None:
            raise ParseError("module must declare an entry call")

        doc: dict[str, Any] = {
            "schema": "bloodv2.ir.v1",
            "module": mod_name,
            "functions": functions,
            "entry": entry,
        }
        if profile != "hosted":
            doc["profile"] = profile
        if mmio_regions:
            os_meta["mmio_regions"] = mmio_regions
        if os_meta:
            doc["os_meta"] = os_meta
        return doc

    def _parse_fn(self) -> dict[str, Any]:
        self.expect_kw("fn")
        name = self.expect_ident("function")
        self.expect_op("(")
        params: list[dict[str, str]] = []
        param_names: set[str] = set()
        if self.peek() != ("OP", ")"):
            while True:
                pn = self.expect_ident("param")
                if pn in param_names:
                    raise ParseError(f"duplicate parameter {pn!r} in fn {name!r}")
                param_names.add(pn)
                self.expect_op(":")
                ptype = self.expect_ident("param type")
                if ptype != "i64":
                    raise ParseError(f"only i64 params supported in v0.2, got {ptype!r}")
                params.append({"name": pn, "type": "i64"})
                if self.peek() == ("OP", ","):
                    self.next()
                    continue
                break
        self.expect_op(")")
        self.expect_op("->")
        rtype = self.expect_ident("return_type")
        if rtype != "i64":
            raise ParseError(f"only i64 return_type supported in v0.2, got {rtype!r}")
        needs: list[str] = []
        fails: list[str] = []
        requires: list[dict[str, Any]] = []
        while self.peek() is not None and self.peek() != ("OP", "{"):
            tok = self.peek()
            if tok == ("IDENT", "needs"):
                self.next()
                needs = self.parse_string_list()
                if needs:
                    raise ParseError(f"function {name!r}: non-empty needs not permitted in pure v0.2 subset: {needs!r}")
            elif tok == ("IDENT", "fails"):
                self.next()
                fails = self.parse_string_list()
            elif tok == ("IDENT", "requires"):
                self.next()
                self.expect_op("(")
                left = self.parse_expr()
                kind, op = self.next()
                if kind != "OP" or op not in CMP_OPS:
                    raise ParseError(f"expected comparison op in requires(), got {op!r}")
                right = self.parse_expr()
                self.expect_op(")")
                requires.append({"op": op, "left": left, "right": right})
            else:
                raise ParseError(f"unexpected clause in fn {name!r}: {tok!r}")
        self.expect_op("{")
        body = self.parse_expr()
        self.expect_op("}")
        fn_doc: dict[str, Any] = {
            "name": name,
            "needs": needs,
            "fails": fails,
            "params": params,
            "return_type": "i64",
            "body": body,
        }
        if requires:
            fn_doc["requires"] = requires
        return fn_doc


def parse_bv2(source: str) -> dict[str, Any]:
    """Parse `.bv2` source text into a validated BV2-IR v1 dictionary."""
    # Strip optional Windows UTF-8 BOM (e.g. PowerShell 5.1 / Notepad saves).
    source = source.removeprefix("\ufeff")
    for ch in source:
        cp = ord(ch)
        if (cp < 0x20 and ch not in ("\n", "\r", "\t")) or cp == 0x7F:
            raise ParseError(f"forbidden ASCII control char U+{cp:04X} in .bv2 source")
    parser = _Parser(_tokenize(source))
    return parser.parse_module()


def main() -> int:
    ap = argparse.ArgumentParser(description="BloodV2 `.bv2` subset parser -> BV2-IR v1 JSON")
    ap.add_argument("input", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    doc = parse_bv2(args.input.read_text(encoding="utf-8"))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
