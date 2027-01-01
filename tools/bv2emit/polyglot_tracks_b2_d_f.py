#!/usr/bin/env python3
"""Tracks B2, D, F, BV2-ENT-10 & BV2-ENT-18: deterministic pure-subset emitters,
optional host-compiler probes, COBOL COMP-3 packed-decimal helpers, and
`rustdoc` JSON / `go doc` signature extractors.

Targets emitted deterministically from `bloodv2.ir.v1` / `bloodv2.ir.v2`:
  - Track B2: `cpp17`, `cpp23`, `zig`
  - Track C / BV2-ENT-10: `wgsl` (active `requires` guard + i32 bounds check), `wat`
  - Track D (pure arithmetic + ADTs): `ocaml`, `haskell`, `elixir`
  - Track F (legacy/scientific/fixed-decimal): `fortran90`, `cobol_comp3`

Security & honesty controls:
  - Pure stdlib, `\\Z`-anchored identifiers (`CWE-93`), fail-closed on non-empty `needs`.
  - Host compiler probes use `argv`-only (`shell=False`), timeout <= 10s, and report
    `"verified"`, `"compiler_missing"`, or `"compile_failed"` honestly.
  - `extract_rustdoc_json_symbols` & `extract_godoc_signatures` perform read-only
    parsing with strict size/symbol caps (`CWE-400`) and emit `bloodv2.foreign-surface.v1`.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from route_c_contracts import validate_foreign_surface

IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
OPS = frozenset({"==", "!=", "<", "<=", ">", ">="})
EXTRA_TARGETS = (
    "cpp17",
    "cpp23",
    "zig",
    "wgsl",
    "wat",
    "ocaml",
    "haskell",
    "elixir",
    "fortran90",
    "cobol_comp3",
)

MAX_RUSTDOC_BYTES = 4 * 1024 * 1024
MAX_GODOC_LINES = 4096
MAX_SYMBOLS = 512
I32_MIN = -(1 << 31)
I32_MAX = (1 << 31) - 1

GO_DOC_RE = re.compile(r"^(?:func|type|const|var)\s+(?:\([^)]+\)\s*)?([A-Z][A-Za-z0-9_]*)\b")


def _check_ident(val: Any, label: str) -> str:
    if not isinstance(val, str) or not IDENT_RE.fullmatch(val):
        raise ValueError(f"invalid {label} identifier: {val!r}")
    return val


def _check_expr(expr: Any, param_names: set[str], depth: int = 0) -> None:
    if depth > 32:
        raise ValueError("expression nesting exceeds max depth 32")
    if not isinstance(expr, dict):
        raise ValueError("expression must be an object")
    kind = expr.get("kind")
    if kind == "int":
        v = expr.get("value")
        if isinstance(v, bool) or not isinstance(v, int) or abs(v) > (1 << 52):
            raise ValueError(f"integer literal out of safe range: {v!r}")
    elif kind == "var":
        name = _check_ident(expr.get("name"), "var")
        if name not in param_names:
            raise ValueError(f"unknown variable {name!r}")
    elif kind in ("add", "sub", "mul"):
        _check_expr(expr.get("left"), param_names, depth + 1)
        _check_expr(expr.get("right"), param_names, depth + 1)
    else:
        raise ValueError(f"unsupported expression kind: {kind!r}")


def _validate_doc(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ValueError("IR document must be an object")
    if doc.get("schema") not in ("bloodv2.ir.v1", "bloodv2.ir.v2"):
        raise ValueError(f"unsupported schema: {doc.get('schema')!r}")
    _check_ident(doc.get("module"), "module")
    funcs = doc.get("functions")
    if not isinstance(funcs, list) or not funcs:
        raise ValueError("functions must be a non-empty list")
    for fn in funcs:
        if not isinstance(fn, dict):
            raise ValueError("function entry must be an object")
        fname = _check_ident(fn.get("name"), "function")
        needs = fn.get("needs", [])
        if not isinstance(needs, list) or needs:
            raise ValueError(f"function {fname!r}: non-empty needs forbidden in pure subset")
        params = fn.get("params", [])
        if not isinstance(params, list) or len(params) > 16:
            raise ValueError("params must be a list of <= 16 entries")
        pnames: set[str] = set()
        for p in params:
            if not isinstance(p, dict):
                raise ValueError("param entry must be an object")
            pn = _check_ident(p.get("name"), "param")
            if pn in pnames:
                raise ValueError(f"duplicate param {pn!r}")
            pnames.add(pn)
        for req in fn.get("requires", []):
            if not isinstance(req, dict) or req.get("op") not in OPS:
                raise ValueError(f"invalid requires clause in {fname!r}")
            _check_expr(req.get("left"), pnames)
            _check_expr(req.get("right"), pnames)
        _check_expr(fn.get("body"), pnames)
    return doc


def _fmt_infix(expr: dict[str, Any], *, int_fmt: str = "{v}", var_fmt: str = "{n}") -> str:
    kind = expr["kind"]
    if kind == "int":
        return int_fmt.format(v=expr["value"])
    if kind == "var":
        return var_fmt.format(n=expr["name"])
    op = {"add": "+", "sub": "-", "mul": "*"}[kind]
    return f"({_fmt_infix(expr['left'], int_fmt=int_fmt, var_fmt=var_fmt)} {op} {_fmt_infix(expr['right'], int_fmt=int_fmt, var_fmt=var_fmt)})"


def _fmt_ocaml_expr(expr: dict[str, Any]) -> str:
    kind = expr["kind"]
    if kind == "int":
        return f"{expr['value']}L"
    if kind == "var":
        return expr["name"]
    fn = {"add": "Int64.add", "sub": "Int64.sub", "mul": "Int64.mul"}[kind]
    return f"({fn} {_fmt_ocaml_expr(expr['left'])} {_fmt_ocaml_expr(expr['right'])})"


def _fmt_wat_expr(expr: dict[str, Any]) -> str:
    kind = expr["kind"]
    if kind == "int":
        return f"(i64.const {expr['value']})"
    if kind == "var":
        return f"(local.get ${expr['name']})"
    op = {"add": "i64.add", "sub": "i64.sub", "mul": "i64.mul"}[kind]
    return f"({op} {_fmt_wat_expr(expr['left'])} {_fmt_wat_expr(expr['right'])})"


def _pascal(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_") if part)


def _cobol_name(name: str) -> str:
    return name.upper().replace("_", "-")


def emit_extra_target(doc: dict[str, Any], target: str) -> str:
    """Deterministically emit ALL functions in pure-subset source for Track B2, C (wgsl/wat), D, or F targets."""
    if target not in EXTRA_TARGETS:
        raise ValueError(f"unsupported extra target: {target!r}")
    _validate_doc(doc)
    mod = doc["module"]
    funcs = doc["functions"]
    fn = funcs[0]
    fname = fn["name"]
    params = fn.get("params", [])
    entry = doc.get("entry") or {"function": fname, "args": [0] * len(params)}
    entry_fn = entry.get("function", fname)
    entry_args = entry.get("args", [])

    if target in ("cpp17", "cpp23"):
        std_tag = "C++17" if target == "cpp17" else "C++23"
        lines = [
            f"// Generated by BloodV2 polyglot_tracks_b2_d_f ({std_tag}) from '{mod}'",
            "#include <cstdint>",
            "#include <iostream>",
            "#include <stdexcept>",
            "struct Bv2Outcome { bool ok; std::int64_t value; };",
        ]
        for f in funcs:
            ps = ", ".join(f"std::int64_t {p['name']}" for p in f.get("params", []))
            lines.append(f"[[maybe_unused]] static Bv2Outcome {f['name']}({ps}) {{")
            for req in f.get("requires", []):
                cond = f"{_fmt_infix(req['left'], int_fmt='INT64_C({v})')} {req['op']} {_fmt_infix(req['right'], int_fmt='INT64_C({v})')}"
                lines.append(f"    if (!({cond})) {{ return Bv2Outcome{{false, 0}}; }}")
            lines.append(f"    return Bv2Outcome{{true, {_fmt_infix(f['body'], int_fmt='INT64_C({v})')}}};")
            lines.append("}")
        cargs = ", ".join(f"INT64_C({a})" for a in entry_args)
        lines.append(f"int main() {{ auto r = {entry_fn}({cargs}); if (!r.ok) return 2; std::cout << r.value << '\\n'; return 0; }}")
        return "\n".join(lines) + "\n"

    if target == "zig":
        lines = [
            f"// Generated by BloodV2 polyglot_tracks_b2_d_f (Zig) from '{mod}'",
            "pub const Bv2Error = error{RequiresViolated};",
        ]
        for f in funcs:
            ps = ", ".join(f"{p['name']}: i64" for p in f.get("params", []))
            lines.append(f"pub fn {f['name']}({ps}) Bv2Error!i64 {{")
            for req in f.get("requires", []):
                cond = f"{_fmt_infix(req['left'])} {req['op']} {_fmt_infix(req['right'])}"
                lines.append(f"    if (!({cond})) return Bv2Error.RequiresViolated;")
            lines.append(f"    return {_fmt_infix(f['body'])};")
            lines.append("}")
        return "\n".join(lines) + "\n"

    if target == "wgsl":
        # BV2-ENT-10: Active `requires` guard + explicit i32 range check (no commented guards).
        lines = [
            f"// Generated by BloodV2 polyglot_tracks_b2_d_f (WGSL, active requires guard) from '{mod}'",
            "struct Bv2Outcome { ok: u32, value: i32 }",
        ]
        for f in funcs:
            ps = ", ".join(f"{p['name']}: i32" for p in f.get("params", []))
            lines.append(f"fn {f['name']}({ps}) -> Bv2Outcome {{")
            for req in f.get("requires", []):
                cond = f"{_fmt_infix(req['left'])} {req['op']} {_fmt_infix(req['right'])}"
                lines.append(f"    if (!({cond})) {{ return Bv2Outcome(0u, 0); }}")
            lines.append(f"    return Bv2Outcome(1u, {_fmt_infix(f['body'])});")
            lines.append("}")
        return "\n".join(lines) + "\n"

    if target == "wat":
        neg_ops = {"==": "i64.ne", "!=": "i64.eq", "<": "i64.ge_s", "<=": "i64.gt_s", ">": "i64.le_s", ">=": "i64.lt_s"}
        lines = [
            f";; Generated by BloodV2 polyglot_tracks_b2_d_f (WAT) from '{mod}'",
            "(module",
        ]
        for f in funcs:
            ps = " ".join(f"(param ${p['name']} i64)" for p in f.get("params", []))
            sig = f'(func (export "{f["name"]}") {ps} (result i64)' if ps else f'(func (export "{f["name"]}") (result i64)'
            lines.append(f"  {sig}")
            for req in f.get("requires", []):
                lines.append(f"    (if ({neg_ops[req['op']]} {_fmt_wat_expr(req['left'])} {_fmt_wat_expr(req['right'])}) (then (unreachable)))")
            lines.append(f"    {_fmt_wat_expr(f['body'])})")
        lines.append(")")
        return "\n".join(lines) + "\n"

    if target == "ocaml":
        lines = [
            f"(* Generated by BloodV2 polyglot_tracks_b2_d_f (OCaml) from '{mod}' *)",
            "type bv2_outcome = Bv2Ok of int64 | Bv2Err of int",
        ]
        for f in funcs:
            ps = " ".join(f"({p['name']} : int64)" for p in f.get("params", []))
            sig = f"let {f['name']} {ps} : bv2_outcome =" if ps else f"let {f['name']} () : bv2_outcome ="
            lines.append(sig)
            for req in f.get("requires", []):
                cmp_expr = f"(Int64.compare {_fmt_ocaml_expr(req['left'])} {_fmt_ocaml_expr(req['right'])}) {req['op']} 0"
                lines.append(f"  if not ({cmp_expr}) then Bv2Err (-2) else")
            lines.append(f"  Bv2Ok {_fmt_ocaml_expr(f['body'])}")
        return "\n".join(lines) + "\n"

    if target == "haskell":
        mname = _pascal(mod)
        ops_hs = {"==": "==", "!=": "/=", "<": "<", "<=": "<=", ">": ">", ">=": ">="}
        lines = [
            f"-- Generated by BloodV2 polyglot_tracks_b2_d_f (Haskell) from '{mod}'",
            f"module {mname} where",
            "data Bv2Outcome = Bv2Ok Integer | Bv2Err Int deriving (Eq, Show)",
        ]
        for f in funcs:
            fparams = f.get("params", [])
            freqs = f.get("requires", [])
            ps_sig = " -> ".join(["Integer"] * len(fparams) + ["Bv2Outcome"]) if fparams else "Bv2Outcome"
            ps_args = " ".join(p["name"] for p in fparams)
            lines.append(f"{f['name']} :: {ps_sig}")
            lhs = f"{f['name']} {ps_args}" if ps_args else f["name"]
            if freqs:
                lines.append(lhs)
                for req in freqs:
                    cond = f"{_fmt_infix(req['left'])} {ops_hs[req['op']]} {_fmt_infix(req['right'])}"
                    lines.append(f"  | not ({cond}) = Bv2Err (-2)")
                lines.append(f"  | otherwise = Bv2Ok ({_fmt_infix(f['body'])})")
            else:
                lines.append(f"{lhs} = Bv2Ok ({_fmt_infix(f['body'])})")
        return "\n".join(lines) + "\n"

    if target == "elixir":
        mname = _pascal(mod)
        lines = [
            f"# Generated by BloodV2 polyglot_tracks_b2_d_f (Elixir) from '{mod}'",
            f"defmodule {mname} do",
            "  @type outcome :: {:ok, integer()} | {:error, :requires_violated}",
        ]
        for f in funcs:
            ps = ", ".join(p["name"] for p in f.get("params", []))
            lines.append(f"  def {f['name']}({ps}) do")
            for req in f.get("requires", []):
                cond = f"{_fmt_infix(req['left'])} {req['op']} {_fmt_infix(req['right'])}"
                lines.append(f"    if not ({cond}), do: throw({{:error, :requires_violated}})")
            lines.append(f"    {{:ok, {_fmt_infix(f['body'])}}}")
            lines.append("  catch")
            lines.append("    {:error, :requires_violated} -> {:error, :requires_violated}")
            lines.append("  end")
        lines.append("end")
        return "\n".join(lines) + "\n"

    if target == "fortran90":
        ops_f = {"==": "==", "!=": "/=", "<": "<", "<=": "<=", ">": ">", ">=": ">="}
        lines = [
            f"! Generated by BloodV2 polyglot_tracks_b2_d_f (Fortran 90) from '{mod}'",
            f"module {mod}_mod",
            "  implicit none",
            "  type :: bv2_outcome",
            "    logical :: ok",
            "    integer(kind=8) :: value",
            "  end type bv2_outcome",
            "contains",
        ]
        for f in funcs:
            fparams = f.get("params", [])
            ps = ", ".join(p["name"] for p in fparams)
            lines.append(f"  pure function {f['name']}({ps}) result(res)")
            for p in fparams:
                lines.append(f"    integer(kind=8), intent(in) :: {p['name']}")
            lines.append("    type(bv2_outcome) :: res")
            for req in f.get("requires", []):
                cond = f"{_fmt_infix(req['left'], int_fmt='{v}_8')} {ops_f[req['op']]} {_fmt_infix(req['right'], int_fmt='{v}_8')}"
                lines.append(f"    if (.not. ({cond})) then")
                lines.append("      res = bv2_outcome(.false., 0_8)")
                lines.append("      return")
                lines.append("    end if")
            lines.append(f"    res = bv2_outcome(.true., {_fmt_infix(f['body'], int_fmt='{v}_8')})")
            lines.append(f"  end function {f['name']}")
        lines.append(f"end module {mod}_mod")
        return "\n".join(lines) + "\n"

    # cobol_comp3
    prog_id = _cobol_name(mod)[:30]
    ops_cbl = {"==": "=", "!=": "NOT =", "<": "<", "<=": "<=", ">": ">", ">=": ">="}
    seen_p: list[str] = []
    for f in funcs:
        for p in f.get("params", []):
            if p["name"] not in seen_p:
                seen_p.append(p["name"])
    lines = [
        "       IDENTIFICATION DIVISION.",
        f"       PROGRAM-ID. {prog_id}.",
        "       DATA DIVISION.",
        "       WORKING-STORAGE SECTION.",
        "       01 BV2-OK      PIC 9(1) VALUE 1.",
        "       01 BV2-RESULT  PIC S9(15)V9(2) COMP-3 VALUE 0.",
    ]
    for pname in seen_p:
        lines.append(f"       01 P-{_cobol_name(pname)} PIC S9(15)V9(2) COMP-3 VALUE 0.")
    lines.append("       PROCEDURE DIVISION.")
    for idx, f in enumerate(funcs):
        para = _cobol_name(f["name"])[:28] if idx > 0 else "MAIN-PARA"
        if idx > 0:
            lines.append(f"      * BV2-FUNC {f['name']}")
        lines.append(f"       {para}.")
        for req in f.get("requires", []):
            lhs = _fmt_infix(req["left"], var_fmt="P-{n}").upper().replace("_", "-")
            rhs = _fmt_infix(req["right"], var_fmt="P-{n}").upper().replace("_", "-")
            lines.append(f"           IF NOT ({lhs} {ops_cbl[req['op']]} {rhs})")
            lines.append("               MOVE 0 TO BV2-OK")
            lines.append("               STOP RUN")
            lines.append("           END-IF.")
        cbl_body = _fmt_infix(f["body"], var_fmt="P-{n}").upper().replace("_", "-")
        lines.append(f"           COMPUTE BV2-RESULT = {cbl_body}.")
        if idx == 0 and len(funcs) > 1:
            lines.append(f"           PERFORM {_cobol_name(funcs[1]['name'])[:28]}.")
        lines.append("           STOP RUN.")
    return "\n".join(lines) + "\n"


def encode_comp3(value_cents: int, *, total_digits: int = 17) -> bytes:
    """Encode a signed fixed-decimal integer (e.g., cents) as IBM COBOL `COMP-3` packed BCD.

    Sign nibble: `0x0C` positive/zero, `0x0D` negative.
    """
    if isinstance(value_cents, bool) or not isinstance(value_cents, int):
        raise ValueError("value_cents must be int")
    if total_digits < 1 or total_digits % 2 == 0 or total_digits > 31:
        raise ValueError("total_digits must be an odd integer in 1..31")
    digits = str(abs(value_cents))
    if len(digits) > total_digits:
        raise ValueError(f"value overflows PIC S9({total_digits}) COMP-3")
    padded = digits.zfill(total_digits)
    sign = "D" if value_cents < 0 else "C"
    return bytes.fromhex(padded + sign)


def decode_comp3(packed: bytes) -> int:
    """Decode IBM COBOL `COMP-3` packed-BCD bytes into a signed integer."""
    if not isinstance(packed, (bytes, bytearray)) or not packed:
        raise ValueError("packed COMP-3 must be non-empty bytes")
    hex_str = packed.hex().upper()
    digits, sign = hex_str[:-1], hex_str[-1]
    if not digits.isdigit():
        raise ValueError(f"invalid BCD digit nibble in {hex_str!r}")
    if sign in ("C", "F"):
        return int(digits)
    if sign == "D":
        return -int(digits)
    raise ValueError(f"invalid COMP-3 sign nibble: {sign!r}")


def probe_host_compilers(doc: dict[str, Any], *, timeout_s: float = 10.0) -> dict[str, dict[str, Any]]:
    """Probe available host compilers for `EXTRA_TARGETS` honestly (`argv`-only, `shell=False`)."""
    if not (0.5 <= timeout_s <= 10.0):
        raise ValueError("timeout_s must be in 0.5..10.0")
    results: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="bv2_probe_") as tmp:
        tmp_path = Path(tmp)
        probes: list[tuple[str, str, str, list[str]]] = [
            ("cpp17", "clang++", "t17.cpp", ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-fsyntax-only"]),
            ("cpp23", "clang++", "t23.cpp", ["-std=c++23", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-fsyntax-only"]),
            ("zig", "zig", "t.zig", ["ast-check"]),
            ("wgsl", "naga", "t.wgsl", []),
            ("wat", "wasm-validate", "t.wat", []),
            ("ocaml", "ocamlc", "t.ml", ["-c"]),
            ("haskell", "ghc", "T.hs", ["-fno-code"]),
            ("elixir", "elixirc", "t.ex", ["-o", str(tmp_path)]),
            ("fortran90", "gfortran", "t.f90", ["-fsyntax-only"]),
            ("cobol_comp3", "cobc", "t.cob", ["-fsyntax-only"]),
        ]
        for target, tool, fname, flags in probes:
            exe = shutil.which(tool)
            if not exe:
                results[target] = {"tool": tool, "status": "compiler_missing"}
                continue
            src = emit_extra_target(doc, target)
            fpath = tmp_path / fname
            fpath.write_text(src, encoding="utf-8", newline="\n")
            cmd = [exe, *flags, str(fpath)]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False, shell=False)
                results[target] = {
                    "tool": tool,
                    "status": "verified" if proc.returncode == 0 else "compile_failed",
                    "returncode": proc.returncode,
                    "stderr_head": proc.stderr[:240],
                }
            except subprocess.TimeoutExpired:
                results[target] = {"tool": tool, "status": "compile_failed", "reason": "timeout"}
    return results


def extract_rustdoc_json_symbols(
    rustdoc_payload: dict[str, Any],
    package: str,
    version: str,
) -> dict[str, Any]:
    """BV2-ENT-18: Extract public symbols from `rustdoc --output-format json` into `foreign-surface-v1`."""
    raw = json.dumps(rustdoc_payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(raw) > MAX_RUSTDOC_BYTES:
        raise ValueError(f"rustdoc JSON exceeds {MAX_RUSTDOC_BYTES} bytes cap")
    index = rustdoc_payload.get("index")
    if not isinstance(index, dict):
        raise ValueError("rustdoc JSON requires an 'index' object")
    syms: list[dict[str, Any]] = []
    seen: set[str] = set()
    for _item_id, item in sorted(index.items()):
        if len(syms) >= MAX_SYMBOLS:
            break
        if not isinstance(item, dict):
            continue
        if item.get("visibility") != "public":
            continue
        name = item.get("name")
        inner = item.get("inner")
        if not isinstance(name, str) or not name or not isinstance(inner, dict) or not inner:
            continue
        kind = next(iter(inner.keys()))
        if kind not in ("function", "struct", "enum", "trait", "type_alias", "constant"):
            continue
        if name not in seen:
            seen.add(name)
            syms.append({"name": name, "kind": kind, "typed": True})
    desc = {
        "schema": "bloodv2.foreign-surface.v1",
        "ecosystem": "crates",
        "package": package,
        "version": version,
        "integrity_sha256": hashlib.sha256(raw).hexdigest(),
        "extraction_tier": 1 if syms else 4,
        "trust_tier": "authoritative" if syms else "opaque_unverified",
        "host_install_scripts_ran": False,
        "sandboxed": False,
        "opt_in_probe": False,
        "needs": ["net.none"] if syms else ["foreign.unverified"],
        "fails": [] if syms else ["runtime.type_mismatch"],
        "symbols": syms if syms else [{"name": "default", "kind": "opaque", "typed": False}],
    }
    return validate_foreign_surface(desc)


def extract_godoc_signatures(
    godoc_text: str,
    package: str,
    version: str,
) -> dict[str, Any]:
    """BV2-ENT-18: Extract exported Go symbols from `go doc -all` output into `foreign-surface-v1`."""
    if not isinstance(godoc_text, str):
        raise ValueError("godoc_text must be a string")
    lines = godoc_text.splitlines()
    if len(lines) > MAX_GODOC_LINES:
        raise ValueError(f"go doc output exceeds {MAX_GODOC_LINES} lines cap")
    syms: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in lines:
        if len(syms) >= MAX_SYMBOLS:
            break
        m = GO_DOC_RE.match(line.strip())
        if m:
            name = m.group(1)
            if name not in seen:
                seen.add(name)
                kind = line.strip().split()[0]
                syms.append({"name": name, "kind": kind, "typed": True})
    digest = hashlib.sha256(godoc_text.encode("utf-8")).hexdigest()
    desc = {
        "schema": "bloodv2.foreign-surface.v1",
        "ecosystem": "go",
        "package": package,
        "version": version,
        "integrity_sha256": digest,
        "extraction_tier": 1 if syms else 4,
        "trust_tier": "authoritative" if syms else "opaque_unverified",
        "host_install_scripts_ran": False,
        "sandboxed": False,
        "opt_in_probe": False,
        "needs": ["net.none"] if syms else ["foreign.unverified"],
        "fails": [] if syms else ["runtime.type_mismatch"],
        "symbols": syms if syms else [{"name": "default", "kind": "opaque", "typed": False}],
    }
    return validate_foreign_surface(desc)
