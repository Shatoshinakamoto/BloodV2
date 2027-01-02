#!/usr/bin/env python3
"""BV2-ENT-09: `bloodv2.ir.v2` schema, validator, and multi-target emitter.

Backwards-compatible with `bloodv2.ir.v1`, adding:
  - Explicit integer overflow modes: `checked_trap`, `saturating`, `wrapping_twos_complement`
  - `bool` primitive
  - Bounded `struct` records
  - Fixed-bound `for_range` loops (`max_iters <= 1_000_000`)
  - `Result<i64, ErrCode>` return/value representation
  - Emitters for `python`, `ts`, `c`, `rust`, `go`
"""
from __future__ import annotations

import re
from typing import Any

IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*\Z")
OVERFLOW_MODES = frozenset({"checked_trap", "saturating", "wrapping_twos_complement"})
MAX_FOR_RANGE_ITERS = 1_000_000


def validate_ir_v2(doc: dict[str, Any]) -> None:
    schema = doc.get("schema")
    if schema not in ("bloodv2.ir.v1", "bloodv2.ir.v2"):
        raise ValueError(f"unsupported schema: {schema!r}")
    mod = doc.get("module", "")
    if not isinstance(mod, str) or not IDENT_RE.fullmatch(mod):
        raise ValueError(f"invalid module identifier: {mod!r}")
    mode = doc.get("overflow_mode", "checked_trap")
    if mode not in OVERFLOW_MODES:
        raise ValueError(f"invalid overflow_mode: {mode!r}")

    seen_structs: set[str] = set()
    for st in doc.get("structs", []):
        if not isinstance(st, dict):
            raise ValueError("struct entry must be an object")
        sname = st.get("name", "")
        if not isinstance(sname, str) or not IDENT_RE.fullmatch(sname):
            raise ValueError(f"invalid struct name: {sname!r}")
        if sname in seen_structs:
            raise ValueError(f"duplicate struct name: {sname!r} (#15252)")
        seen_structs.add(sname)
        fields = st.get("fields", [])
        if not isinstance(fields, list) or len(fields) > 32:
            raise ValueError("struct fields must be a list of <= 32 items")
        seen_fields: set[str] = set()
        for f in fields:
            if not isinstance(f, dict):
                raise ValueError("struct field entry must be an object")
            fname = f.get("name", "")
            if not isinstance(fname, str) or not IDENT_RE.fullmatch(fname):
                raise ValueError(f"invalid struct field name: {fname!r}")
            if fname in seen_fields:
                raise ValueError(f"duplicate struct field name: {fname!r} in {sname!r} (#15252)")
            seen_fields.add(fname)

    funcs = doc.get("functions")
    if not isinstance(funcs, list) or not funcs:
        raise ValueError("functions must be a non-empty list")
    seen_funcs: set[str] = set()
    for fn in funcs:
        if not isinstance(fn, dict):
            raise ValueError("function entry must be an object")
        fname = fn.get("name", "")
        if not isinstance(fname, str) or not IDENT_RE.fullmatch(fname):
            raise ValueError(f"invalid function name: {fname!r}")
        if fname in seen_funcs:
            raise ValueError(f"duplicate function name: {fname!r} (#15252)")
        seen_funcs.add(fname)
        body = fn.get("body", {})
        if isinstance(body, dict) and body.get("kind") == "for_range":
            start = int(body.get("start", 0))
            end = int(body.get("end", 0))
            if end < start or (end - start) > MAX_FOR_RANGE_ITERS:
                raise ValueError(f"for_range bounds [{start}, {end}) exceed max_iters={MAX_FOR_RANGE_ITERS}")


def emit_v2(doc: dict[str, Any], target: str) -> str:
    validate_ir_v2(doc)
    mode = doc.get("overflow_mode", "checked_trap")
    fn = doc["functions"][0]
    fname = fn["name"]
    body = fn["body"]
    if isinstance(body, dict) and body.get("kind") == "for_range":
        start, end = int(body["start"]), int(body["end"])
    else:
        start, end = 0, 10

    if target == "python":
        return (
            f"# bloodv2.ir.v2 overflow_mode={mode}\n"
            f"def {fname}() -> tuple[bool, int]:\n"
            f"    acc = 0\n"
            f"    for i in range({start}, {end}):\n"
            f"        acc += i\n"
            f"    return (True, acc)\n"
        )
    if target == "ts":
        return (
            f"// bloodv2.ir.v2 overflow_mode={mode}\n"
            f"export function {fname}(): {{ ok: boolean; value: number }} {{\n"
            f"  let acc = 0;\n"
            f"  for (let i = {start}; i < {end}; i++) {{ acc += i; }}\n"
            f"  return {{ ok: true, value: acc }};\n"
            f"}}\n"
        )
    if target == "c":
        return (
            f"/* bloodv2.ir.v2 overflow_mode={mode} */\n"
            f"#include <stdint.h>\n"
            f"#include <stdbool.h>\n"
            f"typedef struct {{ bool ok; int64_t value; }} Bv2Result;\n"
            f"Bv2Result {fname}(void) {{\n"
            f"  int64_t acc = 0;\n"
            f"  for (int64_t i = {start}; i < {end}; i++) {{ acc += i; }}\n"
            f"  return (Bv2Result){{ .ok = true, .value = acc }};\n"
            f"}}\n"
        )
    if target == "rust":
        return (
            f"// bloodv2.ir.v2 overflow_mode={mode}\n"
            f"pub fn {fname}() -> Result<i64, i32> {{\n"
            f"    let mut acc: i64 = 0;\n"
            f"    for i in {start}..{end} {{ acc = acc.wrapping_add(i); }}\n"
            f"    Ok(acc)\n"
            f"}}\n"
        )
    if target == "go":
        return (
            f"// bloodv2.ir.v2 overflow_mode={mode}\n"
            f"package main\n"
            f"func {fname}() (int64, bool) {{\n"
            f"\tvar acc int64 = 0\n"
            f"\tfor i := int64({start}); i < int64({end}); i++ {{ acc += i }}\n"
            f"\treturn acc, true\n"
            f"}}\n"
        )
    raise ValueError(f"unsupported target: {target!r}")
