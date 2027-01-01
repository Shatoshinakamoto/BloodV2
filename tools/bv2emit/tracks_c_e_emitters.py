#!/usr/bin/env python3
"""Tracks C & E deterministic pure-subset emitters (`bloodv2.ir.v1` / `bloodv2.ir.v2`).

Track C (Game Dev, 3D Blueprints):
  - `gdscript`         Godot 4 typed GDScript pure wrapper class with active `requires` guards
  - `ue5_cpp`          Unreal Engine 5 `UCLASS` / `UPROPERTY` / `UFUNCTION(BlueprintPure)` stub
  - `blueprint_ir_u39` Deterministic Blueprint IR (`U39`) canonical JSON graph

Track E (HDL & Pure Integer Leaf Assembly):
  - `systemverilog`    Synthesizable combinational SystemVerilog module (`always_comb`, zero latches)
  - `verilog`          Synthesizable combinational Verilog-2001 module (`always @*`, zero latches)
  - `vhdl`             Synthesizable combinational VHDL entity/architecture (`ieee.numeric_std`)
  - `riscv64_asm`      Pure RV64I integer leaf asm (LP64 `a0..a7`, shift-add mul, `ebreak` trap)
  - `arm64_asm`        Pure AArch64 AAPCS64 integer leaf asm (`x0..x7`, `movz`/`movk`, `brk #1` trap)
  - `x86_64_asm`       Pure x86-64 SysV64 integer leaf asm (`rdi..r9`, AT&T syntax, `ud2` trap)

Security & 4-Corner Square Gate controls:
  - Pure stdlib only; ZERO `subprocess`, ZERO shell execution, ZERO network/file I/O.
  - Bounded `\\Z`-anchored identifiers (`CWE-93`), fail-closed on non-empty `needs`.
  - Rejects `bool` masquerading as `int`, caps nesting depth (`<= 32`), param count, and int range.
  - Emits explicit executable `requires` guards (never commented-out guards).
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
OPS = frozenset({"==", "!=", "<", "<=", ">", ">="})
SUPPORTED_SCHEMAS = frozenset({"bloodv2.ir.v1", "bloodv2.ir.v2"})

TRACK_C_TARGETS = ("gdscript", "ue5_cpp", "blueprint_ir_u39")
TRACK_E_TARGETS = ("systemverilog", "verilog", "vhdl", "riscv64_asm", "arm64_asm", "x86_64_asm")
TRACK_C_E_TARGETS = TRACK_C_TARGETS + TRACK_E_TARGETS

MAX_FUNCTIONS = 16
MAX_PARAMS = 16
MAX_DEPTH = 32
MAX_REQUIRES = 32
MAX_INT_ABS = 1 << 52
I32_MIN_EXCLUSIVE = -(1 << 31)
I32_MAX = (1 << 31) - 1
U64_MASK = (1 << 64) - 1

GDSCRIPT_KEYWORDS = frozenset({
    "and", "as", "assert", "await", "break", "breakpoint", "class", "class_name",
    "const", "continue", "elif", "else", "enum", "extends", "false", "for", "func",
    "if", "in", "is", "match", "namespace", "not", "null", "or", "pass", "preload",
    "return", "self", "signal", "static", "super", "tool", "true", "var", "void",
    "while", "yield", "bv2_ok", "bv2_value",
})

UE5_KEYWORDS = frozenset({
    "alignas", "alignof", "and", "asm", "auto", "bool", "break", "case", "catch",
    "char", "class", "const", "constexpr", "continue", "default", "delete", "do",
    "double", "else", "enum", "explicit", "export", "extern", "false", "float",
    "for", "friend", "goto", "if", "inline", "int", "int64", "long", "mutable",
    "namespace", "new", "noexcept", "not", "nullptr", "operator", "or", "private",
    "protected", "public", "register", "return", "short", "signed", "sizeof",
    "static", "struct", "switch", "template", "this", "throw", "true", "try",
    "typedef", "typename", "union", "unsigned", "using", "virtual", "void",
    "volatile", "while", "bv2_ok", "bv2_value",
})

HDL_KEYWORDS = frozenset({
    "abs", "access", "after", "alias", "all", "always", "always_comb", "always_ff",
    "and", "architecture", "array", "assert", "assign", "attribute", "begin", "bit",
    "body", "buffer", "bus", "case", "casex", "casez", "component", "configuration",
    "constant", "default", "disconnect", "downto", "else", "elsif", "end", "entity",
    "enum", "exit", "file", "for", "force", "function", "generate", "generic",
    "group", "guarded", "if", "impure", "in", "inertial", "inout", "input", "int",
    "integer", "is", "label", "library", "linkage", "literal", "logic", "loop",
    "map", "mod", "module", "nand", "new", "next", "nor", "not", "null", "of", "on",
    "open", "or", "others", "out", "output", "package", "parameter", "port",
    "posedge", "negedge", "postponed", "procedure", "process", "pure", "range",
    "record", "reg", "register", "reject", "rem", "report", "return", "rol", "ror",
    "select", "severity", "shared", "signal", "signed", "sla", "sll", "sra", "srl",
    "std_logic", "subtype", "then", "to", "transport", "type", "unaffected",
    "units", "unsigned", "until", "use", "variable", "wait", "when", "while",
    "wire", "with", "xnor", "xor", "bv2_ok", "bv2_result",
})

ASM_RESERVED = frozenset({
    "zero", "ra", "sp", "gp", "tp", "fp", "pc",
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
    "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "add", "sub", "mul", "ret", "cmp", "nop", "ud2", "ebreak", "brk",
})


def _check_ident(val: Any, label: str, *, reserved: frozenset[str] = frozenset()) -> str:
    if not isinstance(val, str) or not IDENT_RE.fullmatch(val):
        raise ValueError(f"invalid {label} identifier: {val!r}")
    if val in reserved:
        raise ValueError(f"reserved keyword not permitted as {label}: {val!r}")
    return val


def _check_expr(expr: Any, param_names: set[str], depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ValueError(f"expression nesting exceeds max depth {MAX_DEPTH}")
    if not isinstance(expr, dict):
        raise ValueError("expression must be an object")
    kind = expr.get("kind")
    if kind == "int":
        val = expr.get("value")
        if isinstance(val, bool) or not isinstance(val, int) or abs(val) > MAX_INT_ABS:
            raise ValueError(f"integer literal out of safe range: {val!r}")
    elif kind == "var":
        name = _check_ident(expr.get("name"), "var")
        if name not in param_names:
            raise ValueError(f"unknown variable {name!r}")
    elif kind in ("add", "sub", "mul"):
        _check_expr(expr.get("left"), param_names, depth + 1)
        _check_expr(expr.get("right"), param_names, depth + 1)
    else:
        raise ValueError(f"unsupported expression kind: {kind!r}")


def _validate_doc(doc: Any, *, reserved: frozenset[str] = frozenset()) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ValueError("IR document must be an object")
    schema = doc.get("schema")
    if schema not in SUPPORTED_SCHEMAS:
        raise ValueError(f"unsupported schema: {schema!r}")
    _check_ident(doc.get("module"), "module", reserved=reserved)
    funcs = doc.get("functions")
    if not isinstance(funcs, list) or not (1 <= len(funcs) <= MAX_FUNCTIONS):
        raise ValueError(f"functions must be a list of 1..{MAX_FUNCTIONS} entries")
    seen_funcs: dict[str, int] = {}
    for fn in funcs:
        if not isinstance(fn, dict):
            raise ValueError("function entry must be an object")
        fname = _check_ident(fn.get("name"), "function", reserved=reserved)
        if fname in seen_funcs:
            raise ValueError(f"duplicate function {fname!r}")
        needs = fn.get("needs", [])
        if not isinstance(needs, list) or needs:
            raise ValueError(f"function {fname!r}: non-empty needs forbidden in pure subset")
        fails = fn.get("fails", [])
        if not isinstance(fails, list):
            raise ValueError(f"function {fname!r}: fails must be a list")
        params = fn.get("params", [])
        if not isinstance(params, list) or len(params) > MAX_PARAMS:
            raise ValueError(f"function {fname!r}: params must be a list of <= {MAX_PARAMS} entries")
        pnames: set[str] = set()
        for p in params:
            if not isinstance(p, dict):
                raise ValueError("param entry must be an object")
            pn = _check_ident(p.get("name"), "param", reserved=reserved)
            if pn in pnames:
                raise ValueError(f"duplicate param {pn!r}")
            if p.get("type", "i64") != "i64":
                raise ValueError(f"unsupported param type {p.get('type')!r} in pure integer subset")
            pnames.add(pn)
        if fn.get("return_type", "i64") != "i64":
            raise ValueError(f"unsupported return_type {fn.get('return_type')!r}")
        reqs = fn.get("requires", [])
        if not isinstance(reqs, list) or len(reqs) > MAX_REQUIRES:
            raise ValueError(f"requires must be a list of <= {MAX_REQUIRES} entries")
        for req in reqs:
            if not isinstance(req, dict) or req.get("op") not in OPS:
                raise ValueError(f"invalid requires clause in {fname!r}")
            _check_expr(req.get("left"), pnames)
            _check_expr(req.get("right"), pnames)
        _check_expr(fn.get("body"), pnames)
        seen_funcs[fname] = len(params)

    entry = doc.get("entry")
    if entry is not None:
        if not isinstance(entry, dict):
            raise ValueError("entry must be an object")
        efn = _check_ident(entry.get("function"), "entry.function", reserved=reserved)
        args = entry.get("args", [])
        if efn not in seen_funcs or not isinstance(args, list) or len(args) != seen_funcs[efn]:
            raise ValueError("entry function or arity mismatch")
        for arg in args:
            if isinstance(arg, bool) or not isinstance(arg, int) or abs(arg) > MAX_INT_ABS:
                raise ValueError(f"entry arg out of safe range: {arg!r}")
    return doc


def _pascal(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_") if part)


def _primary_fn(doc: dict[str, Any]) -> dict[str, Any]:
    entry = doc.get("entry")
    if isinstance(entry, dict):
        ename = entry.get("function")
        for fn in doc["functions"]:
            if fn["name"] == ename:
                return fn
    return doc["functions"][0]


def _fmt_infix(expr: dict[str, Any], *, int_fmt: str = "{v}", var_fmt: str = "{n}") -> str:
    kind = expr["kind"]
    if kind == "int":
        return int_fmt.format(v=expr["value"])
    if kind == "var":
        return var_fmt.format(n=expr["name"])
    op = {"add": "+", "sub": "-", "mul": "*"}[kind]
    lhs = _fmt_infix(expr["left"], int_fmt=int_fmt, var_fmt=var_fmt)
    rhs = _fmt_infix(expr["right"], int_fmt=int_fmt, var_fmt=var_fmt)
    return f"({lhs} {op} {rhs})"


def _fmt_verilog_expr(expr: dict[str, Any]) -> str:
    kind = expr["kind"]
    if kind == "int":
        v = expr["value"]
        return f"-64'sd{abs(v)}" if v < 0 else f"64'sd{v}"
    if kind == "var":
        return expr["name"]
    op = {"add": "+", "sub": "-", "mul": "*"}[kind]
    return f"({_fmt_verilog_expr(expr['left'])} {op} {_fmt_verilog_expr(expr['right'])})"


def _fmt_vhdl_lit(val: int) -> str:
    if I32_MIN_EXCLUSIVE < val <= I32_MAX:
        return f"to_signed({val}, 64)"
    hex64 = f"{val & U64_MASK:016X}"
    return f'signed\'(x"{hex64}")'


def _fmt_vhdl_expr(expr: dict[str, Any]) -> str:
    kind = expr["kind"]
    if kind == "int":
        return _fmt_vhdl_lit(expr["value"])
    if kind == "var":
        return expr["name"]
    lhs = _fmt_vhdl_expr(expr["left"])
    rhs = _fmt_vhdl_expr(expr["right"])
    if kind == "mul":
        return f"resize(({lhs}) * ({rhs}), 64)"
    op = "+" if kind == "add" else "-"
    return f"(({lhs}) {op} ({rhs}))"


def _emit_gdscript(doc: dict[str, Any]) -> str:
    mod = doc["module"]
    cls_name = f"Bv2{_pascal(mod)}"
    lines = [
        f"# Generated by BloodV2 tracks_c_e_emitters (GDScript Godot 4) from '{mod}'",
        "extends RefCounted",
        f"class_name {cls_name}",
        "",
        "class Bv2Outcome:",
        "\tvar ok: bool",
        "\tvar value: int",
        "\tfunc _init(p_ok: bool, p_value: int) -> void:",
        "\t\tok = p_ok",
        "\t\tvalue = p_value",
    ]
    for fn in doc["functions"]:
        ps = ", ".join(f"{p['name']}: int" for p in fn.get("params", []))
        lines.append("")
        lines.append(f"static func {fn['name']}({ps}) -> Bv2Outcome:")
        for req in fn.get("requires", []):
            cond = f"{_fmt_infix(req['left'])} {req['op']} {_fmt_infix(req['right'])}"
            lines.append(f"\tif not ({cond}):")
            lines.append("\t\treturn Bv2Outcome.new(false, 0)")
        lines.append(f"\treturn Bv2Outcome.new(true, {_fmt_infix(fn['body'])})")
    return "\n".join(lines) + "\n"


def _emit_ue5_cpp(doc: dict[str, Any]) -> str:
    mod = doc["module"]
    pascal = _pascal(mod)
    struct_name = f"FBv2{pascal}Outcome"
    class_name = f"UBv2{pascal}Library"
    lines = [
        f"// Generated by BloodV2 tracks_c_e_emitters (UE5 UCLASS/UPROPERTY pure stub) from '{mod}'",
        "#pragma once",
        '#include "CoreMinimal.h"',
        '#include "Kismet/BlueprintFunctionLibrary.h"',
        f'#include "Bv2{pascal}Library.generated.h"',
        "",
        'USTRUCT(BlueprintType)',
        f"struct {struct_name}",
        "{",
        "\tGENERATED_BODY()",
        "",
        '\tUPROPERTY(BlueprintReadOnly, Category = "BloodV2")',
        "\tbool bOk = false;",
        "",
        '\tUPROPERTY(BlueprintReadOnly, Category = "BloodV2")',
        "\tint64 Value = 0;",
        "};",
        "",
        "UCLASS()",
        f"class {class_name} : public UBlueprintFunctionLibrary",
        "{",
        "\tGENERATED_BODY()",
        "",
        "public:",
    ]
    for fn in doc["functions"]:
        fn_pascal = _pascal(fn["name"])
        ps = ", ".join(f"int64 {p['name']}" for p in fn.get("params", []))
        lines.append('\tUFUNCTION(BlueprintPure, Category = "BloodV2")')
        lines.append(f"\tstatic {struct_name} {fn_pascal}({ps})")
        lines.append("\t{")
        lines.append(f"\t\t{struct_name} Result;")
        for req in fn.get("requires", []):
            lhs = _fmt_infix(req["left"], int_fmt="static_cast<int64>({v}LL)")
            rhs = _fmt_infix(req["right"], int_fmt="static_cast<int64>({v}LL)")
            lines.append(f"\t\tif (!({lhs} {req['op']} {rhs}))")
            lines.append("\t\t{")
            lines.append("\t\t\tResult.bOk = false;")
            lines.append("\t\t\tResult.Value = 0;")
            lines.append("\t\t\treturn Result;")
            lines.append("\t\t}")
        lines.append("\t\tResult.bOk = true;")
        lines.append(f"\t\tResult.Value = {_fmt_infix(fn['body'], int_fmt='static_cast<int64>({v}LL)')};")
        lines.append("\t\treturn Result;")
        lines.append("\t}")
    lines.append("};")
    return "\n".join(lines) + "\n"


def _emit_blueprint_ir_u39(doc: dict[str, Any]) -> str:
    mod = doc["module"]
    fn = _primary_fn(doc)
    fname = fn["name"]
    params = fn.get("params", [])
    reqs = fn.get("requires", [])
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
    seq = [0]

    def next_id(prefix: str) -> str:
        seq[0] += 1
        return f"n_{seq[0]:04d}_{prefix}"

    entry_id = next_id("entry")
    nodes.append({
        "id": entry_id,
        "op": "FunctionEntry",
        "name": fname,
        "pins_out": [{"name": p["name"], "type": "int64"} for p in params],
    })

    def lower_expr(expr: dict[str, Any]) -> str:
        kind = expr["kind"]
        if kind == "int":
            nid = next_id("const_i64")
            nodes.append({"id": nid, "op": "ConstInt64", "value": expr["value"], "pins_out": [{"name": "out", "type": "int64"}]})
            return f"{nid}.out"
        if kind == "var":
            return f"{entry_id}.{expr['name']}"
        lhs_ref = lower_expr(expr["left"])
        rhs_ref = lower_expr(expr["right"])
        op_name = {"add": "AddInt64", "sub": "SubInt64", "mul": "MulInt64"}[kind]
        nid = next_id(kind)
        nodes.append({
            "id": nid,
            "op": op_name,
            "pins_in": [{"name": "lhs", "type": "int64"}, {"name": "rhs", "type": "int64"}],
            "pins_out": [{"name": "out", "type": "int64"}],
        })
        edges.append({"from": lhs_ref, "to": f"{nid}.lhs"})
        edges.append({"from": rhs_ref, "to": f"{nid}.rhs"})
        return f"{nid}.out"

    guard_refs: list[str] = []
    for req in reqs:
        lhs_ref = lower_expr(req["left"])
        rhs_ref = lower_expr(req["right"])
        gid = next_id("requires_cmp")
        nodes.append({
            "id": gid,
            "op": "CompareInt64",
            "comparator": req["op"],
            "fail_behavior": "return_err_outcome",
            "pins_in": [{"name": "lhs", "type": "int64"}, {"name": "rhs", "type": "int64"}],
            "pins_out": [{"name": "ok", "type": "bool"}],
        })
        edges.append({"from": lhs_ref, "to": f"{gid}.lhs"})
        edges.append({"from": rhs_ref, "to": f"{gid}.rhs"})
        guard_refs.append(f"{gid}.ok")

    body_ref = lower_expr(fn["body"])
    ret_id = next_id("return")
    nodes.append({
        "id": ret_id,
        "op": "ReturnOutcome",
        "pins_in": [{"name": "guards", "type": "bool[]"}, {"name": "value", "type": "int64"}],
        "pins_out": [],
    })
    for idx, gref in enumerate(guard_refs):
        edges.append({"from": gref, "to": f"{ret_id}.guard_{idx}"})
    edges.append({"from": body_ref, "to": f"{ret_id}.value"})

    extra_funcs = [
        {"name": f["name"], "params": [p["name"] for p in f.get("params", [])], "requires_count": len(f.get("requires", [])), "body": f["body"]}
        for f in doc["functions"]
        if f["name"] != fname
    ]
    canonical_body: dict[str, Any] = {
        "schema": "bloodv2.blueprint-ir.u39.v1",
        "source_schema": doc["schema"],
        "module": mod,
        "function": fname,
        "pure": True,
        "needs": [],
        "nodes": nodes,
        "edges": edges,
    }
    if extra_funcs:
        canonical_body["additional_functions"] = extra_funcs
    digest = hashlib.sha256(
        json.dumps(canonical_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    payload = {**canonical_body, "graph_sha256": digest}
    return json.dumps(payload, sort_keys=True, indent=2) + "\n"


def _emit_systemverilog(doc: dict[str, Any]) -> str:
    mod = doc["module"]
    lines = [
        f"// Generated by BloodV2 tracks_c_e_emitters (SystemVerilog combinational) from '{mod}'",
        "`default_nettype none",
    ]
    for fn in doc["functions"]:
        params = fn.get("params", [])
        reqs = fn.get("requires", [])
        mod_name = f"bv2_{mod}_{fn['name']}"
        ports = [f"  input  logic signed [63:0] {p['name']}" for p in params]
        ports.append("  output logic               bv2_ok")
        ports.append("  output logic signed [63:0] bv2_result")
        lines.extend([
            f"module {mod_name} (",
            ",\n".join(ports),
            ");",
            "  always_comb begin",
        ])
        if reqs:
            for idx, req in enumerate(reqs):
                kw = "if" if idx == 0 else "else if"
                cond = f"{_fmt_verilog_expr(req['left'])} {req['op']} {_fmt_verilog_expr(req['right'])}"
                lines.append(f"    {kw} (!({cond})) begin")
                lines.append("      bv2_ok     = 1'b0;")
                lines.append("      bv2_result = 64'sd0;")
                lines.append("    end")
            lines.append("    else begin")
            lines.append("      bv2_ok     = 1'b1;")
            lines.append(f"      bv2_result = {_fmt_verilog_expr(fn['body'])};")
            lines.append("    end")
        else:
            lines.append("    bv2_ok     = 1'b1;")
            lines.append(f"    bv2_result = {_fmt_verilog_expr(fn['body'])};")
        lines.extend(["  end", "endmodule"])
    lines.append("`default_nettype wire")
    return "\n".join(lines) + "\n"


def _emit_verilog(doc: dict[str, Any]) -> str:
    mod = doc["module"]
    lines = [f"// Generated by BloodV2 tracks_c_e_emitters (Verilog-2001 combinational) from '{mod}'"]
    for fn in doc["functions"]:
        params = fn.get("params", [])
        reqs = fn.get("requires", [])
        mod_name = f"bv2_{mod}_{fn['name']}"
        ports = [f"  input  signed [63:0] {p['name']}" for p in params]
        ports.append("  output reg               bv2_ok")
        ports.append("  output reg signed [63:0] bv2_result")
        lines.extend([
            f"module {mod_name} (",
            ",\n".join(ports),
            ");",
            "  always @(*) begin",
        ])
        if reqs:
            for idx, req in enumerate(reqs):
                kw = "if" if idx == 0 else "else if"
                cond = f"{_fmt_verilog_expr(req['left'])} {req['op']} {_fmt_verilog_expr(req['right'])}"
                lines.append(f"    {kw} (!({cond})) begin")
                lines.append("      bv2_ok     = 1'b0;")
                lines.append("      bv2_result = 64'sd0;")
                lines.append("    end")
            lines.append("    else begin")
            lines.append("      bv2_ok     = 1'b1;")
            lines.append(f"      bv2_result = {_fmt_verilog_expr(fn['body'])};")
            lines.append("    end")
        else:
            lines.append("    bv2_ok     = 1'b1;")
            lines.append(f"    bv2_result = {_fmt_verilog_expr(fn['body'])};")
        lines.extend(["  end", "endmodule"])
    return "\n".join(lines) + "\n"


def _emit_vhdl(doc: dict[str, Any]) -> str:
    mod = doc["module"]
    ops_vhdl = {"==": "=", "!=": "/=", "<": "<", "<=": "<=", ">": ">", ">=": ">="}
    lines = [f"-- Generated by BloodV2 tracks_c_e_emitters (VHDL combinational) from '{mod}'"]
    for fn in doc["functions"]:
        params = fn.get("params", [])
        reqs = fn.get("requires", [])
        ent_name = f"bv2_{mod}_{fn['name']}"
        ports = [f"    {p['name']} : in  signed(63 downto 0)" for p in params]
        ports.append("    bv2_ok     : out std_logic")
        ports.append("    bv2_result : out signed(63 downto 0)")
        lines.extend([
            "library ieee;",
            "use ieee.std_logic_1164.all;",
            "use ieee.numeric_std.all;",
            "",
            f"entity {ent_name} is",
            "  port (",
            ";\n".join(ports),
            "  );",
            f"end entity {ent_name};",
            "",
            f"architecture rtl of {ent_name} is",
            "begin",
        ])
        if reqs:
            conds = [
                f"(({_fmt_vhdl_expr(r['left'])}) {ops_vhdl[r['op']]} ({_fmt_vhdl_expr(r['right'])}))"
                for r in reqs
            ]
            guard_expr = " and ".join(conds)
            lines.append(f"  bv2_ok     <= '1' when ({guard_expr}) else '0';")
            lines.append(f"  bv2_result <= {_fmt_vhdl_expr(fn['body'])} when ({guard_expr}) else (others => '0');")
        else:
            lines.append("  bv2_ok     <= '1';")
            lines.append(f"  bv2_result <= {_fmt_vhdl_expr(fn['body'])};")
        lines.append("end architecture rtl;")
    return "\n".join(lines) + "\n"


def _emit_riscv64_expr(
    expr: dict[str, Any],
    param_regs: dict[str, str],
    lines: list[str],
    lbl_prefix: str,
    mul_seq: list[int],
) -> None:
    kind = expr["kind"]
    if kind == "int":
        lines.append(f"  li t0, {expr['value']}")
    elif kind == "var":
        lines.append(f"  mv t0, {param_regs[expr['name']]}")
    else:
        _emit_riscv64_expr(expr["left"], param_regs, lines, lbl_prefix, mul_seq)
        _emit_riscv64_expr(expr["right"], param_regs, lines, lbl_prefix, mul_seq)
        lines.append("  ld t1, 0(sp)")
        lines.append("  addi sp, sp, 16")
        lines.append("  ld t0, 0(sp)")
        lines.append("  addi sp, sp, 16")
        if kind == "add":
            lines.append("  add t0, t0, t1")
        elif kind == "sub":
            lines.append("  sub t0, t0, t1")
        else:
            # Pure RV64I (no M extension) exact mod-2^64 shift-and-add multiply.
            mul_seq[0] += 1
            mid = mul_seq[0]
            loop_lbl = f"{lbl_prefix}_mul_loop_{mid}"
            skip_lbl = f"{lbl_prefix}_mul_skip_{mid}"
            done_lbl = f"{lbl_prefix}_mul_done_{mid}"
            lines.extend([
                "  li t2, 0",
                "  mv t3, t0",
                "  mv t4, t1",
                f"{loop_lbl}:",
                f"  beq t4, x0, {done_lbl}",
                "  andi t5, t4, 1",
                f"  beq t5, x0, {skip_lbl}",
                "  add t2, t2, t3",
                f"{skip_lbl}:",
                "  slli t3, t3, 1",
                "  srli t4, t4, 1",
                f"  jal x0, {loop_lbl}",
                f"{done_lbl}:",
                "  mv t0, t2",
            ])
    lines.append("  addi sp, sp, -16")
    lines.append("  sd t0, 0(sp)")


def _emit_riscv64_asm(doc: dict[str, Any]) -> str:
    mod = doc["module"]
    arg_regs = ("a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7")
    lines = [
        f"# Generated by BloodV2 tracks_c_e_emitters (RISC-V RV64I leaf asm) from '{mod}'",
        "# abi=lp64 isa=rv64i freestanding=true trap=ebreak",
        ".text",
    ]
    for fn in doc["functions"]:
        params = fn.get("params", [])
        if len(params) > len(arg_regs):
            raise ValueError(f"riscv64_asm supports up to 8 register params ({fn['name']})")
        param_regs = {p["name"]: arg_regs[i] for i, p in enumerate(params)}
        lbl_prefix = f".L_rv64_{fn['name']}"
        mul_seq = [0]
        lines.append(f".globl {fn['name']}")
        lines.append(f"{fn['name']}:")
        for idx, req in enumerate(fn.get("requires", [])):
            _emit_riscv64_expr(req["left"], param_regs, lines, lbl_prefix, mul_seq)
            _emit_riscv64_expr(req["right"], param_regs, lines, lbl_prefix, mul_seq)
            lines.append("  ld t1, 0(sp)")
            lines.append("  addi sp, sp, 16")
            lines.append("  ld t0, 0(sp)")
            lines.append("  addi sp, sp, 16")
            fail_lbl = f"{lbl_prefix}_req_fail_{idx}"
            op = req["op"]
            if op == "==":
                lines.append(f"  bne t0, t1, {fail_lbl}")
            elif op == "!=":
                lines.append(f"  beq t0, t1, {fail_lbl}")
            elif op == "<":
                lines.append(f"  bge t0, t1, {fail_lbl}")
            elif op == "<=":
                lines.append(f"  blt t1, t0, {fail_lbl}")
            elif op == ">":
                lines.append(f"  bge t1, t0, {fail_lbl}")
            else:  # ">="
                lines.append(f"  blt t0, t1, {fail_lbl}")
            ok_lbl = f"{lbl_prefix}_req_ok_{idx}"
            lines.append(f"  jal x0, {ok_lbl}")
            lines.append(f"{fail_lbl}:")
            lines.append("  ebreak")
            lines.append(f"{ok_lbl}:")
        _emit_riscv64_expr(fn["body"], param_regs, lines, lbl_prefix, mul_seq)
        lines.append("  ld a0, 0(sp)")
        lines.append("  addi sp, sp, 16")
        lines.append("  jalr x0, 0(ra)")
    return "\n".join(lines) + "\n"


def _emit_arm64_mov_imm64(val: int, reg: str, lines: list[str]) -> None:
    uval = val & U64_MASK
    lines.append(f"  movz {reg}, #{uval & 0xFFFF}")
    for shift in (16, 32, 48):
        chunk = (uval >> shift) & 0xFFFF
        if chunk:
            lines.append(f"  movk {reg}, #{chunk}, lsl #{shift}")


def _emit_arm64_expr(expr: dict[str, Any], param_regs: dict[str, str], lines: list[str]) -> None:
    kind = expr["kind"]
    if kind == "int":
        _emit_arm64_mov_imm64(expr["value"], "x9", lines)
    elif kind == "var":
        lines.append(f"  mov x9, {param_regs[expr['name']]}")
    else:
        _emit_arm64_expr(expr["left"], param_regs, lines)
        _emit_arm64_expr(expr["right"], param_regs, lines)
        lines.append("  ldr x10, [sp], #16")
        lines.append("  ldr x9, [sp], #16")
        if kind == "add":
            lines.append("  add x9, x9, x10")
        elif kind == "sub":
            lines.append("  sub x9, x9, x10")
        else:
            lines.append("  mul x9, x9, x10")
    lines.append("  str x9, [sp, #-16]!")


def _emit_arm64_asm(doc: dict[str, Any]) -> str:
    mod = doc["module"]
    arg_regs = ("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7")
    bcond_neg = {"==": "b.ne", "!=": "b.eq", "<": "b.ge", "<=": "b.gt", ">": "b.le", ">=": "b.lt"}
    lines = [
        f"// Generated by BloodV2 tracks_c_e_emitters (ARM64 AAPCS64 leaf asm) from '{mod}'",
        "// abi=aapcs64 freestanding=true trap=brk",
        ".text",
    ]
    for fn in doc["functions"]:
        params = fn.get("params", [])
        if len(params) > len(arg_regs):
            raise ValueError(f"arm64_asm supports up to 8 register params ({fn['name']})")
        param_regs = {p["name"]: arg_regs[i] for i, p in enumerate(params)}
        lines.append(f".globl {fn['name']}")
        lines.append(f"{fn['name']}:")
        for idx, req in enumerate(fn.get("requires", [])):
            _emit_arm64_expr(req["left"], param_regs, lines)
            _emit_arm64_expr(req["right"], param_regs, lines)
            lines.append("  ldr x10, [sp], #16")
            lines.append("  ldr x9, [sp], #16")
            lines.append("  cmp x9, x10")
            fail_lbl = f".L_arm64_{fn['name']}_req_fail_{idx}"
            ok_lbl = f".L_arm64_{fn['name']}_req_ok_{idx}"
            lines.append(f"  {bcond_neg[req['op']]} {fail_lbl}")
            lines.append(f"  b {ok_lbl}")
            lines.append(f"{fail_lbl}:")
            lines.append("  brk #1")
            lines.append(f"{ok_lbl}:")
        _emit_arm64_expr(fn["body"], param_regs, lines)
        lines.append("  ldr x0, [sp], #16")
        lines.append("  ret")
    return "\n".join(lines) + "\n"


def _emit_x86_64_expr(expr: dict[str, Any], param_regs: dict[str, str], lines: list[str]) -> None:
    kind = expr["kind"]
    if kind == "int":
        lines.append(f"  movabsq ${expr['value']}, %rax")
    elif kind == "var":
        lines.append(f"  movq {param_regs[expr['name']]}, %rax")
    else:
        _emit_x86_64_expr(expr["left"], param_regs, lines)
        _emit_x86_64_expr(expr["right"], param_regs, lines)
        lines.append("  popq %r10")
        lines.append("  popq %rax")
        if kind == "add":
            lines.append("  addq %r10, %rax")
        elif kind == "sub":
            lines.append("  subq %r10, %rax")
        else:
            lines.append("  imulq %r10, %rax")
    lines.append("  pushq %rax")


def _emit_x86_64_asm(doc: dict[str, Any]) -> str:
    mod = doc["module"]
    sysv_regs = ("%rdi", "%rsi", "%rdx", "%rcx", "%r8", "%r9")
    jcc_neg = {"==": "jne", "!=": "je", "<": "jge", "<=": "jg", ">": "jle", ">=": "jl"}
    lines = [
        f"# Generated by BloodV2 tracks_c_e_emitters (x86-64 SysV64 leaf asm) from '{mod}'",
        "# abi=sysv64 freestanding=true trap=ud2",
        ".text",
    ]
    for fn in doc["functions"]:
        params = fn.get("params", [])
        if len(params) > len(sysv_regs):
            raise ValueError(f"x86_64_asm supports up to 6 register params ({fn['name']})")
        param_regs = {p["name"]: sysv_regs[i] for i, p in enumerate(params)}
        lines.append(f".globl {fn['name']}")
        lines.append(f"{fn['name']}:")
        for idx, req in enumerate(fn.get("requires", [])):
            _emit_x86_64_expr(req["left"], param_regs, lines)
            _emit_x86_64_expr(req["right"], param_regs, lines)
            lines.append("  popq %r10")
            lines.append("  popq %rax")
            lines.append("  cmpq %r10, %rax")
            fail_lbl = f".L_x64_{fn['name']}_req_fail_{idx}"
            ok_lbl = f".L_x64_{fn['name']}_req_ok_{idx}"
            lines.append(f"  {jcc_neg[req['op']]} {fail_lbl}")
            lines.append(f"  jmp {ok_lbl}")
            lines.append(f"{fail_lbl}:")
            lines.append("  ud2")
            lines.append(f"{ok_lbl}:")
        _emit_x86_64_expr(fn["body"], param_regs, lines)
        lines.append("  popq %rax")
        lines.append("  ret")
    return "\n".join(lines) + "\n"


def emit_track_c_e(doc: dict[str, Any], target: str) -> str:
    """Deterministically emit Track C or Track E output with zero shell execution."""
    if target not in TRACK_C_E_TARGETS:
        raise ValueError(f"unsupported Track C/E target: {target!r}")
    reserved_map = {
        "gdscript": GDSCRIPT_KEYWORDS,
        "ue5_cpp": UE5_KEYWORDS,
        "blueprint_ir_u39": frozenset(),
        "systemverilog": HDL_KEYWORDS,
        "verilog": HDL_KEYWORDS,
        "vhdl": HDL_KEYWORDS,
        "riscv64_asm": ASM_RESERVED,
        "arm64_asm": ASM_RESERVED,
        "x86_64_asm": ASM_RESERVED,
    }
    validated = _validate_doc(doc, reserved=reserved_map[target])
    emitters = {
        "gdscript": _emit_gdscript,
        "ue5_cpp": _emit_ue5_cpp,
        "blueprint_ir_u39": _emit_blueprint_ir_u39,
        "systemverilog": _emit_systemverilog,
        "verilog": _emit_verilog,
        "vhdl": _emit_vhdl,
        "riscv64_asm": _emit_riscv64_asm,
        "arm64_asm": _emit_arm64_asm,
        "x86_64_asm": _emit_x86_64_asm,
    }
    return emitters[target](validated)
