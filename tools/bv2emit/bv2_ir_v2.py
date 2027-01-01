#!/usr/bin/env python3
"""NXH-OSS-03: `BV2-IR v2` rich schema, validator, reference evaluator, and 8-target transpiler.

Selective clean-room parity from `anomalyco/blood`:
  - `#14309`: Checked `Scalar.range` casts (`range_cast` traps/returns `ok=false` out of `[min, max]`)
  - `#14331`: Finite IEEE-754 float guards (`finite_f64_op` rejects `NaN`/`±Inf` on operands & result)
  - `#14315`: `wasm32`-safe `u8`/`u16` narrow shift masks (`rhs & (width-1)` and result mask)
  - `#14305`: Transparent C wrapper rules (`abi == "c"`, `transparent is True`, zero hidden allocation)

Supports:
  - `struct` records
  - tagged `enum` variants (discriminant tag + optional payload)
  - fuel-bounded `while` and `for` loops (`max_fuel <= 1_000_000`)
  - checked `Scalar.range` casts (`#14309`)
  - finite IEEE-754 `f64` operations (`#14331`)
  - `wasm32`-safe `u8`/`u16` narrow shifts (`#14315`)
  - UTF-8 string constants (NUL-free, bounded length)
  - transparent C wrappers (`#14305`)

Transpiles cleanly to all 8 canonical targets (+ `js` plain-JS alias):
  `c`, `cpp`, `rust`, `go`, `python`, `ts`, `csharp`, `java`
"""
from __future__ import annotations

import math
import re
from typing import Any

TARGETS = ("c", "cpp", "rust", "go", "python", "ts", "csharp", "java")
ALL_TARGETS = TARGETS + ("js",)
IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}\Z")
PRIMITIVE_TYPES = frozenset({"i64", "u8", "u16", "f64", "bool", "str"})
FLOAT_OPS = frozenset({"add", "sub", "mul", "div"})
CWRAP_OPS = frozenset({"add", "sub", "mul"})
SHIFT_DIRS = frozenset({"shl", "shr"})
MAX_FUEL = 1_000_000
MAX_STR_LEN = 4096
MAX_FIELDS = 32
MAX_VARIANTS = 32


def sample_bv2_ir_v2_module() -> dict[str, Any]:
    """Canonical `BV2-IR v2` module exercising every NXH-OSS-03 construct & safety rule."""
    return {
        "schema": "bloodv2.ir.v2.rich",
        "module": "bv2_ir_v2_demo",
        "structs": [
            {
                "name": "pair_record",
                "fields": [
                    {"name": "left", "type": "i64"},
                    {"name": "right", "type": "i64"},
                    {"name": "active", "type": "bool"},
                ],
                "init": {"left": 12, "right": 30, "active": True},
            }
        ],
        "enums": [
            {
                "name": "event_tag",
                "variants": [
                    {"name": "idle", "tag": 0, "payload_type": None},
                    {"name": "value", "tag": 1, "payload_type": "i64"},
                ],
                "sample_variant": "value",
                "sample_payload": 55,
            }
        ],
        "constants": [
            {"name": "greeting_utf8", "type": "str", "value": "bv2-ok-\u03b1\u03b2"},
        ],
        "for_loop": {"start": 0, "end": 10, "step": 1, "fuel": 20},
        "while_loop": {"limit": 6, "fuel": 10},
        "while_exhaust": {"limit": 100, "fuel": 4},
        "range_cast_ok": {"value": 42, "min": 0, "max": 100, "target_type": "u8"},
        "range_cast_bad": {"value": 150, "min": 0, "max": 100, "target_type": "u8"},
        "finite_float_ok": {"op": "add", "lhs": 1.5, "rhs": 2.25},
        "finite_float_bad": {"op": "div", "lhs": 1.0, "rhs": 0.0},
        "narrow_shift_u8": {"width": 8, "dir": "shl", "lhs": 0x12, "rhs": 9},
        "narrow_shift_u16": {"width": 16, "dir": "shl", "lhs": 0x1234, "rhs": 17},
        "c_wrapper": {
            "name": "bv2_cwrap_add",
            "abi": "c",
            "transparent": True,
            "op": "add",
            "params": [{"name": "a", "type": "i64"}, {"name": "b", "type": "i64"}],
            "return_type": "i64",
            "sample_args": [19, 23],
        },
    }


def _check_ident(name: Any, label: str) -> str:
    if not isinstance(name, str) or not IDENT_RE.fullmatch(name):
        raise ValueError(f"invalid {label} identifier: {name!r}")
    return name


def _check_int(val: Any, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{label} must be an integer, got {val!r}")
    return val


def _check_finite_float(val: Any, label: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{label} must be a number, got {val!r}")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"{label} must be finite IEEE-754 (#14331), got {val!r}")
    return f


def _validate_utf8_str(val: Any, label: str) -> str:
    if not isinstance(val, str):
        raise ValueError(f"{label} must be a string")
    if len(val.encode("utf-8")) > MAX_STR_LEN:
        raise ValueError(f"{label} exceeds MAX_STR_LEN={MAX_STR_LEN}")
    for ch in val:
        cp = ord(ch)
        if cp == 0:
            raise ValueError(f"{label} contains forbidden NUL byte")
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError(f"{label} contains invalid UTF-16 surrogate")
        if cp < 0x20 and ch not in ("\n", "\r", "\t"):
            raise ValueError(f"{label} contains forbidden control char U+{cp:04X}")
    return val


def validate_bv2_ir_v2(doc: dict[str, Any]) -> None:
    if not isinstance(doc, dict):
        raise ValueError("IR document must be an object")
    if doc.get("schema") not in ("bloodv2.ir.v2.rich", "bloodv2.ir.v2"):
        raise ValueError(f"unsupported BV2-IR v2 schema: {doc.get('schema')!r}")
    _check_ident(doc.get("module"), "module")

    structs = doc.get("structs", [])
    if not isinstance(structs, list) or not structs:
        raise ValueError("structs must be a non-empty list")
    for st in structs:
        _check_ident(st.get("name"), "struct")
        fields = st.get("fields", [])
        if not isinstance(fields, list) or not fields or len(fields) > MAX_FIELDS:
            raise ValueError(f"struct fields must have 1..{MAX_FIELDS} entries")
        seen: set[str] = set()
        for f in fields:
            fname = _check_ident(f.get("name"), "field")
            if fname in seen:
                raise ValueError(f"duplicate struct field: {fname!r}")
            seen.add(fname)
            if f.get("type") not in PRIMITIVE_TYPES:
                raise ValueError(f"unsupported field type: {f.get('type')!r}")

    enums = doc.get("enums", [])
    if not isinstance(enums, list) or not enums:
        raise ValueError("enums must be a non-empty list")
    for en in enums:
        _check_ident(en.get("name"), "enum")
        variants = en.get("variants", [])
        if not isinstance(variants, list) or not variants or len(variants) > MAX_VARIANTS:
            raise ValueError(f"enum variants must have 1..{MAX_VARIANTS} entries")
        vnames: set[str] = set()
        tags: set[int] = set()
        for v in variants:
            vname = _check_ident(v.get("name"), "variant")
            tag = _check_int(v.get("tag"), "variant.tag")
            if vname in vnames or tag in tags or tag < 0:
                raise ValueError(f"duplicate/negative enum variant: {vname!r} tag={tag}")
            vnames.add(vname)
            tags.add(tag)
            pt = v.get("payload_type")
            if pt is not None and pt not in PRIMITIVE_TYPES:
                raise ValueError(f"unsupported variant payload_type: {pt!r}")
        if en.get("sample_variant") not in vnames:
            raise ValueError(f"unknown sample_variant: {en.get('sample_variant')!r}")

    for c in doc.get("constants", []):
        _check_ident(c.get("name"), "constant")
        ctype = c.get("type")
        if ctype == "str":
            _validate_utf8_str(c.get("value"), f"constant.{c['name']}")
        elif ctype in ("i64", "u8", "u16"):
            _check_int(c.get("value"), f"constant.{c['name']}")
        elif ctype == "f64":
            _check_finite_float(c.get("value"), f"constant.{c['name']}")
        elif ctype == "bool":
            if not isinstance(c.get("value"), bool):
                raise ValueError(f"constant.{c['name']} must be bool")
        else:
            raise ValueError(f"unsupported constant type: {ctype!r}")

    fl = doc["for_loop"]
    f_start = _check_int(fl.get("start"), "for_loop.start")
    f_end = _check_int(fl.get("end"), "for_loop.end")
    f_step = _check_int(fl.get("step", 1), "for_loop.step")
    f_fuel = _check_int(fl.get("fuel"), "for_loop.fuel")
    if f_step <= 0 or f_end < f_start or f_fuel < 1 or f_fuel > MAX_FUEL:
        raise ValueError(f"invalid for_loop bounds/fuel (max_fuel={MAX_FUEL})")

    for key in ("while_loop", "while_exhaust"):
        wl = doc[key]
        w_lim = _check_int(wl.get("limit"), f"{key}.limit")
        w_fuel = _check_int(wl.get("fuel"), f"{key}.fuel")
        if w_lim < 0 or w_fuel < 1 or w_fuel > MAX_FUEL:
            raise ValueError(f"invalid {key} bounds/fuel (max_fuel={MAX_FUEL})")

    for key in ("range_cast_ok", "range_cast_bad"):
        rc = doc[key]
        _check_int(rc.get("value"), f"{key}.value")
        lo = _check_int(rc.get("min"), f"{key}.min")
        hi = _check_int(rc.get("max"), f"{key}.max")
        if lo > hi:
            raise ValueError(f"{key}: min ({lo}) > max ({hi}) (#14309)")
        if rc.get("target_type") not in ("u8", "u16", "i32", "i64"):
            raise ValueError(f"{key}: unsupported target_type {rc.get('target_type')!r}")

    for key in ("finite_float_ok", "finite_float_bad"):
        ff = doc[key]
        if ff.get("op") not in FLOAT_OPS:
            raise ValueError(f"{key}: unsupported float op {ff.get('op')!r}")
        _check_finite_float(ff.get("lhs"), f"{key}.lhs")
        _check_finite_float(ff.get("rhs"), f"{key}.rhs")

    for key, req_w in (("narrow_shift_u8", 8), ("narrow_shift_u16", 16)):
        ns = doc[key]
        if _check_int(ns.get("width"), f"{key}.width") != req_w:
            raise ValueError(f"{key}: width must be {req_w} (#14315)")
        if ns.get("dir") not in SHIFT_DIRS:
            raise ValueError(f"{key}: invalid shift dir {ns.get('dir')!r}")
        _check_int(ns.get("lhs"), f"{key}.lhs")
        _check_int(ns.get("rhs"), f"{key}.rhs")

    cw = doc["c_wrapper"]
    _check_ident(cw.get("name"), "c_wrapper.name")
    if cw.get("abi") != "c" or cw.get("transparent") is not True:
        raise ValueError("c_wrapper must declare abi='c' and transparent=true (#14305)")
    if cw.get("varargs") or cw.get("heap_alloc"):
        raise ValueError("transparent c_wrapper forbids varargs and heap allocation (#14305)")
    if cw.get("op") not in CWRAP_OPS:
        raise ValueError(f"unsupported c_wrapper op: {cw.get('op')!r}")
    params = cw.get("params", [])
    if len(params) != 2 or any(p.get("type") != "i64" for p in params):
        raise ValueError("transparent c_wrapper expects exactly two i64 params")
    if cw.get("return_type") != "i64":
        raise ValueError("transparent c_wrapper return_type must be 'i64'")
    sargs = cw.get("sample_args", [])
    if len(sargs) != 2:
        raise ValueError("c_wrapper.sample_args must contain 2 ints")
    _check_int(sargs[0], "c_wrapper.sample_args[0]")
    _check_int(sargs[1], "c_wrapper.sample_args[1]")


def _eval_finite_f64(op: str, lhs: float, rhs: float) -> tuple[bool, float]:
    if not (math.isfinite(lhs) and math.isfinite(rhs)):
        return False, 0.0
    if op == "add":
        r = lhs + rhs
    elif op == "sub":
        r = lhs - rhs
    elif op == "mul":
        r = lhs * rhs
    else:
        if rhs == 0.0:
            return False, 0.0
        r = lhs / rhs
    if not math.isfinite(r):
        return False, 0.0
    return True, r


def _eval_narrow_shift(width: int, direction: str, lhs: int, rhs: int) -> int:
    val_mask = (1 << width) - 1
    sh_mask = width - 1
    ul = lhs & val_mask
    sh = rhs & sh_mask
    return ((ul << sh) if direction == "shl" else (ul >> sh)) & val_mask


def _fmt_float_canonical(val: float) -> str:
    txt = f"{val:.6g}"
    return "0" if txt == "-0" else txt


def eval_bv2_ir_v2(doc: dict[str, Any]) -> dict[str, Any]:
    """Deterministic Python reference evaluator matching all 8 transpiler targets."""
    validate_bv2_ir_v2(doc)
    st_init = doc["structs"][0]["init"]
    st_val = int(st_init["left"]) + int(st_init["right"]) if st_init["active"] else 0
    en_val = int(doc["enums"][0]["sample_payload"])

    fl = doc["for_loop"]
    for_acc = 0
    fuel = int(fl["fuel"])
    i = int(fl["start"])
    while i < int(fl["end"]):
        if fuel <= 0:
            break
        for_acc += i
        i += int(fl.get("step", 1))
        fuel -= 1

    def _run_while(limit: int, wfuel: int) -> tuple[int, int]:
        w_acc = 0
        wi = 0
        f = wfuel
        while wi < limit:
            if f <= 0:
                return w_acc, 0
            w_acc += wi
            wi += 1
            f -= 1
        return w_acc, 1

    while_acc, _ = _run_while(int(doc["while_loop"]["limit"]), int(doc["while_loop"]["fuel"]))
    _, fuel_ok = _run_while(int(doc["while_exhaust"]["limit"]), int(doc["while_exhaust"]["fuel"]))

    rc_ok_spec = doc["range_cast_ok"]
    rc_ok_val = rc_ok_spec["value"] if rc_ok_spec["min"] <= rc_ok_spec["value"] <= rc_ok_spec["max"] else 0
    rc_bad_spec = doc["range_cast_bad"]
    rc_bad_ok = 1 if rc_bad_spec["min"] <= rc_bad_spec["value"] <= rc_bad_spec["max"] else 0

    ff_ok_spec = doc["finite_float_ok"]
    f_ok_flag, f_ok_val = _eval_finite_f64(ff_ok_spec["op"], float(ff_ok_spec["lhs"]), float(ff_ok_spec["rhs"]))
    ff_bad_spec = doc["finite_float_bad"]
    f_bad_flag, _ = _eval_finite_f64(ff_bad_spec["op"], float(ff_bad_spec["lhs"]), float(ff_bad_spec["rhs"]))

    ns8 = doc["narrow_shift_u8"]
    u8_val = _eval_narrow_shift(8, ns8["dir"], ns8["lhs"], ns8["rhs"])
    ns16 = doc["narrow_shift_u16"]
    u16_val = _eval_narrow_shift(16, ns16["dir"], ns16["lhs"], ns16["rhs"])

    cw = doc["c_wrapper"]
    a, b = int(cw["sample_args"][0]), int(cw["sample_args"][1])
    cwrap_val = (a + b) if cw["op"] == "add" else ((a - b) if cw["op"] == "sub" else (a * b))

    utf8_len = len(doc["constants"][0]["value"].encode("utf-8"))
    return {
        "struct": st_val,
        "enum": en_val,
        "for": for_acc,
        "while": while_acc,
        "fuel_ok": fuel_ok,
        "rc_ok": rc_ok_val if rc_ok_spec["min"] <= rc_ok_spec["value"] <= rc_ok_spec["max"] else -1,
        "rc_bad": rc_bad_ok,
        "f_ok": _fmt_float_canonical(f_ok_val) if f_ok_flag else "ERR",
        "f_bad": 1 if f_bad_flag else 0,
        "u8": u8_val,
        "u16": u16_val,
        "cwrap": cwrap_val,
        "utf8_len": utf8_len,
    }


def format_canonical_output(res: dict[str, Any]) -> str:
    return (
        f"struct={res['struct']}|enum={res['enum']}|for={res['for']}|while={res['while']}|"
        f"fuel_ok={res['fuel_ok']}|rc_ok={res['rc_ok']}|rc_bad={res['rc_bad']}|"
        f"f_ok={res['f_ok']}|f_bad={res['f_bad']}|u8={res['u8']}|u16={res['u16']}|"
        f"cwrap={res['cwrap']}|utf8_len={res['utf8_len']}"
    )


def _escape_str(s: str) -> str:
    out: list[str] = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(ch)
    return "".join(out)


def _op_sym(op: str) -> str:
    return {"add": "+", "sub": "-", "mul": "*", "div": "/"}[op]


def _float_op_code(op: str) -> int:
    return {"add": 0, "sub": 1, "mul": 2, "div": 3}[op]


def _cwrap_op_expr(op: str, a: str = "a", b: str = "b") -> str:
    return f"{a} {_op_sym(op)} {b}"


def _pascal_case(name: str) -> str:
    return "".join(p.capitalize() for p in name.split("_"))


def emit_bv2_ir_v2(doc: dict[str, Any], target: str, *, java_class_name: str = "Bv2IrV2Prog") -> str:
    """Transpile a validated `BV2-IR v2` module to any of the 8 targets (+ `js` alias)."""
    validate_bv2_ir_v2(doc)
    if target not in ALL_TARGETS:
        raise ValueError(f"unsupported BV2-IR v2 target {target!r}; expected one of {ALL_TARGETS}")

    st_init = doc["structs"][0]["init"]
    st_left, st_right, st_active = int(st_init["left"]), int(st_init["right"]), bool(st_init["active"])
    en_payload = int(doc["enums"][0]["sample_payload"])
    utf8_esc = _escape_str(doc["constants"][0]["value"])
    fl = doc["for_loop"]
    f_start, f_end, f_step, f_fuel = int(fl["start"]), int(fl["end"]), int(fl.get("step", 1)), int(fl["fuel"])
    wl = doc["while_loop"]
    w_lim, w_fuel = int(wl["limit"]), int(wl["fuel"])
    wx = doc["while_exhaust"]
    wx_lim, wx_fuel = int(wx["limit"]), int(wx["fuel"])
    rc_ok = doc["range_cast_ok"]
    rc_bad = doc["range_cast_bad"]
    ff_ok = doc["finite_float_ok"]
    ff_bad = doc["finite_float_bad"]
    ns8 = doc["narrow_shift_u8"]
    ns16 = doc["narrow_shift_u16"]
    cw = doc["c_wrapper"]
    cw_name = cw["name"]
    cw_op = cw["op"]
    cw_a, cw_b = int(cw["sample_args"][0]), int(cw["sample_args"][1])
    sh8_op = "<<" if ns8["dir"] == "shl" else ">>"
    sh16_op = "<<" if ns16["dir"] == "shl" else ">>"
    ff_ok_code = _float_op_code(ff_ok["op"])
    ff_bad_code = _float_op_code(ff_bad["op"])

    if target == "c":
        return f"""\
/* bloodv2.ir.v2.rich target=c (#14309 #14331 #14315 #14305) */
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {{ int64_t left; int64_t right; bool active; }} PairRecord;
typedef enum {{ EVT_IDLE = 0, EVT_VALUE = 1 }} EventTag;
typedef struct {{ EventTag tag; int64_t payload; }} Event;
typedef struct {{ bool ok; int64_t value; }} Bv2I64Result;
typedef struct {{ bool ok; double value; }} Bv2F64Result;
typedef struct {{ bool ok; int64_t value; }} Bv2LoopResult;

static Bv2I64Result bv2_range_cast(int64_t v, int64_t lo, int64_t hi) {{
    if (v < lo || v > hi) return (Bv2I64Result){{ false, 0 }};
    return (Bv2I64Result){{ true, v }};
}}

static Bv2F64Result bv2_finite_f64(int op, double lhs, double rhs) {{
    if (!isfinite(lhs) || !isfinite(rhs)) return (Bv2F64Result){{ false, 0.0 }};
    double r = 0.0;
    if (op == 0) r = lhs + rhs;
    else if (op == 1) r = lhs - rhs;
    else if (op == 2) r = lhs * rhs;
    else {{ if (rhs == 0.0) return (Bv2F64Result){{ false, 0.0 }}; r = lhs / rhs; }}
    if (!isfinite(r)) return (Bv2F64Result){{ false, 0.0 }};
    return (Bv2F64Result){{ true, r }};
}}

static uint64_t bv2_narrow_shift_u8(uint64_t lhs, uint64_t rhs) {{
    return (((lhs & 0xFFULL) {sh8_op} (rhs & 7ULL)) & 0xFFULL);
}}

static uint64_t bv2_narrow_shift_u16(uint64_t lhs, uint64_t rhs) {{
    return (((lhs & 0xFFFFULL) {sh16_op} (rhs & 15ULL)) & 0xFFFFULL);
}}

static Bv2LoopResult bv2_while_bounded(int64_t limit, int64_t fuel) {{
    int64_t acc = 0, i = 0;
    while (i < limit) {{
        if (fuel <= 0) return (Bv2LoopResult){{ false, acc }};
        acc += i; i += 1; fuel -= 1;
    }}
    return (Bv2LoopResult){{ true, acc }};
}}

int64_t {cw_name}(int64_t a, int64_t b) {{
    return {_cwrap_op_expr(cw_op)};
}}

int main(void) {{
    PairRecord p = {{ {st_left}LL, {st_right}LL, {'true' if st_active else 'false'} }};
    int64_t st_val = p.active ? (p.left + p.right) : 0;
    Event ev = {{ EVT_VALUE, {en_payload}LL }};
    int64_t en_val = (ev.tag == EVT_VALUE) ? ev.payload : 0;
    int64_t for_acc = 0, ffuel = {f_fuel}LL;
    for (int64_t i = {f_start}LL; i < {f_end}LL; i += {f_step}LL) {{
        if (ffuel <= 0) break;
        for_acc += i; ffuel -= 1;
    }}
    Bv2LoopResult wl = bv2_while_bounded({w_lim}LL, {w_fuel}LL);
    Bv2LoopResult wx = bv2_while_bounded({wx_lim}LL, {wx_fuel}LL);
    Bv2I64Result rco = bv2_range_cast({int(rc_ok['value'])}LL, {int(rc_ok['min'])}LL, {int(rc_ok['max'])}LL);
    Bv2I64Result rcb = bv2_range_cast({int(rc_bad['value'])}LL, {int(rc_bad['min'])}LL, {int(rc_bad['max'])}LL);
    Bv2F64Result ffo = bv2_finite_f64({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r});
    Bv2F64Result ffb = bv2_finite_f64({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r});
    uint64_t u8v = bv2_narrow_shift_u8({int(ns8['lhs'])}ULL, {int(ns8['rhs'])}ULL);
    uint64_t u16v = bv2_narrow_shift_u16({int(ns16['lhs'])}ULL, {int(ns16['rhs'])}ULL);
    int64_t cwv = {cw_name}({cw_a}LL, {cw_b}LL);
    const char *msg = "{utf8_esc}";
    size_t ulen = strlen(msg);
    printf("struct=%lld|enum=%lld|for=%lld|while=%lld|fuel_ok=%d|rc_ok=%lld|rc_bad=%d|f_ok=%.6g|f_bad=%d|u8=%llu|u16=%llu|cwrap=%lld|utf8_len=%zu\\n",
        (long long)st_val, (long long)en_val, (long long)for_acc, (long long)wl.value, wx.ok ? 1 : 0,
        (long long)(rco.ok ? rco.value : -1), rcb.ok ? 1 : 0, ffo.ok ? ffo.value : 0.0, ffb.ok ? 1 : 0,
        (unsigned long long)u8v, (unsigned long long)u16v, (long long)cwv, ulen);
    return 0;
}}
"""

    if target == "cpp":
        return f"""\
// bloodv2.ir.v2.rich target=cpp (#14309 #14331 #14315 #14305)
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>

struct PairRecord {{ int64_t left; int64_t right; bool active; }};
enum class EventTag {{ Idle = 0, Value = 1 }};
struct Event {{ EventTag tag; int64_t payload; }};
struct I64Res {{ bool ok; int64_t value; }};
struct F64Res {{ bool ok; double value; }};

static I64Res bv2_range_cast(int64_t v, int64_t lo, int64_t hi) {{
    if (v < lo || v > hi) return {{ false, 0 }};
    return {{ true, v }};
}}

static F64Res bv2_finite_f64(int op, double lhs, double rhs) {{
    if (!std::isfinite(lhs) || !std::isfinite(rhs)) return {{ false, 0.0 }};
    double r = 0.0;
    if (op == 0) r = lhs + rhs;
    else if (op == 1) r = lhs - rhs;
    else if (op == 2) r = lhs * rhs;
    else {{ if (rhs == 0.0) return {{ false, 0.0 }}; r = lhs / rhs; }}
    if (!std::isfinite(r)) return {{ false, 0.0 }};
    return {{ true, r }};
}}

static uint64_t bv2_narrow_shift_u8(uint64_t lhs, uint64_t rhs) {{
    return (((lhs & 0xFFULL) {sh8_op} (rhs & 7ULL)) & 0xFFULL);
}}

static uint64_t bv2_narrow_shift_u16(uint64_t lhs, uint64_t rhs) {{
    return (((lhs & 0xFFFFULL) {sh16_op} (rhs & 15ULL)) & 0xFFFFULL);
}}

static I64Res bv2_while_bounded(int64_t limit, int64_t fuel) {{
    int64_t acc = 0, i = 0;
    while (i < limit) {{
        if (fuel <= 0) return {{ false, acc }};
        acc += i; i += 1; fuel -= 1;
    }}
    return {{ true, acc }};
}}

extern "C" int64_t {cw_name}(int64_t a, int64_t b) {{
    return {_cwrap_op_expr(cw_op)};
}}

int main() {{
    PairRecord p{{ {st_left}LL, {st_right}LL, {'true' if st_active else 'false'} }};
    int64_t st_val = p.active ? (p.left + p.right) : 0;
    Event ev{{ EventTag::Value, {en_payload}LL }};
    int64_t en_val = (ev.tag == EventTag::Value) ? ev.payload : 0;
    int64_t for_acc = 0, ffuel = {f_fuel}LL;
    for (int64_t i = {f_start}LL; i < {f_end}LL; i += {f_step}LL) {{
        if (ffuel <= 0) break;
        for_acc += i; ffuel -= 1;
    }}
    auto wl = bv2_while_bounded({w_lim}LL, {w_fuel}LL);
    auto wx = bv2_while_bounded({wx_lim}LL, {wx_fuel}LL);
    auto rco = bv2_range_cast({int(rc_ok['value'])}LL, {int(rc_ok['min'])}LL, {int(rc_ok['max'])}LL);
    auto rcb = bv2_range_cast({int(rc_bad['value'])}LL, {int(rc_bad['min'])}LL, {int(rc_bad['max'])}LL);
    auto ffo = bv2_finite_f64({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r});
    auto ffb = bv2_finite_f64({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r});
    uint64_t u8v = bv2_narrow_shift_u8({int(ns8['lhs'])}ULL, {int(ns8['rhs'])}ULL);
    uint64_t u16v = bv2_narrow_shift_u16({int(ns16['lhs'])}ULL, {int(ns16['rhs'])}ULL);
    int64_t cwv = {cw_name}({cw_a}LL, {cw_b}LL);
    std::string msg = "{utf8_esc}";
    std::printf("struct=%lld|enum=%lld|for=%lld|while=%lld|fuel_ok=%d|rc_ok=%lld|rc_bad=%d|f_ok=%.6g|f_bad=%d|u8=%llu|u16=%llu|cwrap=%lld|utf8_len=%zu\\n",
        static_cast<long long>(st_val), static_cast<long long>(en_val), static_cast<long long>(for_acc),
        static_cast<long long>(wl.value), wx.ok ? 1 : 0,
        static_cast<long long>(rco.ok ? rco.value : -1), rcb.ok ? 1 : 0,
        ffo.ok ? ffo.value : 0.0, ffb.ok ? 1 : 0,
        static_cast<unsigned long long>(u8v), static_cast<unsigned long long>(u16v),
        static_cast<long long>(cwv), msg.size());
    return 0;
}}
"""

    if target == "rust":
        return f"""\
// bloodv2.ir.v2.rich target=rust (#14309 #14331 #14315 #14305)
struct PairRecord {{ left: i64, right: i64, active: bool }}
enum Event {{ Value(i64) }}

fn bv2_range_cast(v: i64, lo: i64, hi: i64) -> Option<i64> {{
    if v < lo || v > hi {{ None }} else {{ Some(v) }}
}}

fn bv2_finite_f64(op: i32, lhs: f64, rhs: f64) -> Option<f64> {{
    if !lhs.is_finite() || !rhs.is_finite() {{ return None; }}
    let r = match op {{
        0 => lhs + rhs,
        1 => lhs - rhs,
        2 => lhs * rhs,
        _ => {{ if rhs == 0.0 {{ return None; }} lhs / rhs }}
    }};
    if r.is_finite() {{ Some(r) }} else {{ None }}
}}

fn bv2_narrow_shift_u8(lhs: u64, rhs: u64) -> u64 {{
    ((lhs & 0xFF) {sh8_op} (rhs & 7)) & 0xFF
}}

fn bv2_narrow_shift_u16(lhs: u64, rhs: u64) -> u64 {{
    ((lhs & 0xFFFF) {sh16_op} (rhs & 15)) & 0xFFFF
}}

fn bv2_while_bounded(limit: i64, mut fuel: i64) -> (bool, i64) {{
    let mut acc = 0_i64;
    let mut i = 0_i64;
    while i < limit {{
        if fuel <= 0 {{ return (false, acc); }}
        acc += i;
        i += 1;
        fuel -= 1;
    }}
    (true, acc)
}}

#[unsafe(no_mangle)]
pub extern "C" fn {cw_name}(a: i64, b: i64) -> i64 {{
    {_cwrap_op_expr(cw_op)}
}}

fn main() {{
    let p = PairRecord {{ left: {st_left}, right: {st_right}, active: {'true' if st_active else 'false'} }};
    let st_val = if p.active {{ p.left + p.right }} else {{ 0 }};
    let ev = Event::Value({en_payload});
    let Event::Value(en_val) = ev;
    let mut for_acc = 0_i64;
    let mut ffuel = {f_fuel}_i64;
    let mut i = {f_start}_i64;
    while i < {f_end}_i64 {{
        if ffuel <= 0 {{ break; }}
        for_acc += i;
        i += {f_step}_i64;
        ffuel -= 1;
    }}
    let (_, wl_val) = bv2_while_bounded({w_lim}, {w_fuel});
    let (wx_ok, _) = bv2_while_bounded({wx_lim}, {wx_fuel});
    let rco = bv2_range_cast({int(rc_ok['value'])}, {int(rc_ok['min'])}, {int(rc_ok['max'])}).unwrap_or(-1);
    let rcb = i32::from(bv2_range_cast({int(rc_bad['value'])}, {int(rc_bad['min'])}, {int(rc_bad['max'])}).is_some());
    let ffo = bv2_finite_f64({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r}).unwrap_or(0.0);
    let ffb = i32::from(bv2_finite_f64({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r}).is_some());
    let u8v = bv2_narrow_shift_u8({int(ns8['lhs'])}, {int(ns8['rhs'])});
    let u16v = bv2_narrow_shift_u16({int(ns16['lhs'])}, {int(ns16['rhs'])});
    let cwv = {cw_name}({cw_a}, {cw_b});
    let msg = "{utf8_esc}";
    println!(
        "struct={{}}|enum={{}}|for={{}}|while={{}}|fuel_ok={{}}|rc_ok={{}}|rc_bad={{}}|f_ok={{}}|f_bad={{}}|u8={{}}|u16={{}}|cwrap={{}}|utf8_len={{}}",
        st_val, en_val, for_acc, wl_val, i32::from(wx_ok), rco, rcb, ffo, ffb, u8v, u16v, cwv, msg.len()
    );
}}
"""

    if target == "go":
        return f"""\
// bloodv2.ir.v2.rich target=go (#14309 #14331 #14315 #14305)
package main

import (
\t"fmt"
\t"math"
)

type PairRecord struct {{
\tleft   int64
\tright  int64
\tactive bool
}}

type EventTag int

const (
\tEventIdle  EventTag = 0
\tEventValue EventTag = 1
)

type Event struct {{
\ttag     EventTag
\tpayload int64
}}

func bv2RangeCast(v, lo, hi int64) (int64, bool) {{
\tif v < lo || v > hi {{
\t\treturn 0, false
\t}}
\treturn v, true
}}

func bv2FiniteF64(op int, lhs, rhs float64) (float64, bool) {{
\tif math.IsNaN(lhs) || math.IsInf(lhs, 0) || math.IsNaN(rhs) || math.IsInf(rhs, 0) {{
\t\treturn 0, false
\t}}
\tvar r float64
\tswitch op {{
\tcase 0:
\t\tr = lhs + rhs
\tcase 1:
\t\tr = lhs - rhs
\tcase 2:
\t\tr = lhs * rhs
\tdefault:
\t\tif rhs == 0 {{
\t\t\treturn 0, false
\t\t}}
\t\tr = lhs / rhs
\t}}
\tif math.IsNaN(r) || math.IsInf(r, 0) {{
\t\treturn 0, false
\t}}
\treturn r, true
}}

func bv2NarrowShiftU8(lhs, rhs uint64) uint64 {{
\treturn ((lhs & 0xFF) {sh8_op} (rhs & 7)) & 0xFF
}}

func bv2NarrowShiftU16(lhs, rhs uint64) uint64 {{
\treturn ((lhs & 0xFFFF) {sh16_op} (rhs & 15)) & 0xFFFF
}}

func bv2WhileBounded(limit, fuel int64) (int64, bool) {{
\tvar acc, i int64
\tfor i < limit {{
\t\tif fuel <= 0 {{
\t\t\treturn acc, false
\t\t}}
\t\tacc += i
\t\ti++
\t\tfuel--
\t}}
\treturn acc, true
}}

func {cw_name}(a, b int64) int64 {{
\treturn {_cwrap_op_expr(cw_op)}
}}

func b2i(b bool) int {{
\tif b {{
\t\treturn 1
\t}}
\treturn 0
}}

func main() {{
\tp := PairRecord{{left: {st_left}, right: {st_right}, active: {'true' if st_active else 'false'}}}
\tvar stVal int64
\tif p.active {{
\t\tstVal = p.left + p.right
\t}}
\tev := Event{{tag: EventValue, payload: {en_payload}}}
\tvar enVal int64
\tif ev.tag == EventValue {{
\t\tenVal = ev.payload
\t}}
\tvar forAcc int64
\tffuel := int64({f_fuel})
\tfor i := int64({f_start}); i < int64({f_end}); i += int64({f_step}) {{
\t\tif ffuel <= 0 {{
\t\t\tbreak
\t\t}}
\t\tforAcc += i
\t\tffuel--
\t}}
\twlVal, _ := bv2WhileBounded({w_lim}, {w_fuel})
\t_, wxOk := bv2WhileBounded({wx_lim}, {wx_fuel})
\trco, rcoOk := bv2RangeCast({int(rc_ok['value'])}, {int(rc_ok['min'])}, {int(rc_ok['max'])})
\tif !rcoOk {{
\t\trco = -1
\t}}
\t_, rcbOk := bv2RangeCast({int(rc_bad['value'])}, {int(rc_bad['min'])}, {int(rc_bad['max'])})
\tffo, ffoOk := bv2FiniteF64({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r})
\tif !ffoOk {{
\t\tffo = 0
\t}}
\t_, ffbOk := bv2FiniteF64({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r})
\tu8v := bv2NarrowShiftU8({int(ns8['lhs'])}, {int(ns8['rhs'])})
\tu16v := bv2NarrowShiftU16({int(ns16['lhs'])}, {int(ns16['rhs'])})
\tcwv := {cw_name}({cw_a}, {cw_b})
\tmsg := "{utf8_esc}"
\tfmt.Printf("struct=%d|enum=%d|for=%d|while=%d|fuel_ok=%d|rc_ok=%d|rc_bad=%d|f_ok=%.6g|f_bad=%d|u8=%d|u16=%d|cwrap=%d|utf8_len=%d\\n",
\t\tstVal, enVal, forAcc, wlVal, b2i(wxOk), rco, b2i(rcbOk), ffo, b2i(ffbOk), u8v, u16v, cwv, len(msg))
}}
"""

    if target == "python":
        return f"""\
# bloodv2.ir.v2.rich target=python (#14309 #14331 #14315 #14305)
from dataclasses import dataclass
import math


@dataclass(frozen=True)
class PairRecord:
    left: int
    right: int
    active: bool


@dataclass(frozen=True)
class Event:
    tag: str
    payload: int


def bv2_range_cast(v: int, lo: int, hi: int) -> tuple[bool, int]:
    return (True, v) if lo <= v <= hi else (False, 0)


def bv2_finite_f64(op: int, lhs: float, rhs: float) -> tuple[bool, float]:
    if not (math.isfinite(lhs) and math.isfinite(rhs)):
        return (False, 0.0)
    if op == 0:
        r = lhs + rhs
    elif op == 1:
        r = lhs - rhs
    elif op == 2:
        r = lhs * rhs
    else:
        if rhs == 0.0:
            return (False, 0.0)
        r = lhs / rhs
    return (True, r) if math.isfinite(r) else (False, 0.0)


def bv2_narrow_shift_u8(lhs: int, rhs: int) -> int:
    return ((lhs & 0xFF) {sh8_op} (rhs & 7)) & 0xFF


def bv2_narrow_shift_u16(lhs: int, rhs: int) -> int:
    return ((lhs & 0xFFFF) {sh16_op} (rhs & 15)) & 0xFFFF


def bv2_while_bounded(limit: int, fuel: int) -> tuple[bool, int]:
    acc = 0
    i = 0
    while i < limit:
        if fuel <= 0:
            return (False, acc)
        acc += i
        i += 1
        fuel -= 1
    return (True, acc)


def {cw_name}(a: int, b: int) -> int:
    # transparent C-ABI contract (#14305)
    return {_cwrap_op_expr(cw_op)}


def main() -> None:
    p = PairRecord({st_left}, {st_right}, {st_active})
    st_val = (p.left + p.right) if p.active else 0
    ev = Event("value", {en_payload})
    en_val = ev.payload if ev.tag == "value" else 0
    for_acc = 0
    ffuel = {f_fuel}
    for i in range({f_start}, {f_end}, {f_step}):
        if ffuel <= 0:
            break
        for_acc += i
        ffuel -= 1
    _, wl_val = bv2_while_bounded({w_lim}, {w_fuel})
    wx_ok, _ = bv2_while_bounded({wx_lim}, {wx_fuel})
    rco_ok, rco_val = bv2_range_cast({int(rc_ok['value'])}, {int(rc_ok['min'])}, {int(rc_ok['max'])})
    rcb_ok, _ = bv2_range_cast({int(rc_bad['value'])}, {int(rc_bad['min'])}, {int(rc_bad['max'])})
    ffo_ok, ffo_val = bv2_finite_f64({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r})
    ffb_ok, _ = bv2_finite_f64({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r})
    u8v = bv2_narrow_shift_u8({int(ns8['lhs'])}, {int(ns8['rhs'])})
    u16v = bv2_narrow_shift_u16({int(ns16['lhs'])}, {int(ns16['rhs'])})
    cwv = {cw_name}({cw_a}, {cw_b})
    msg = "{utf8_esc}"
    ulen = len(msg.encode("utf-8"))
    f_str = f"{{ffo_val:.6g}}" if ffo_ok else "ERR"
    if f_str == "-0":
        f_str = "0"
    print(
        f"struct={{st_val}}|enum={{en_val}}|for={{for_acc}}|while={{wl_val}}|fuel_ok={{int(wx_ok)}}|"
        f"rc_ok={{rco_val if rco_ok else -1}}|rc_bad={{int(rcb_ok)}}|f_ok={{f_str}}|f_bad={{int(ffb_ok)}}|"
        f"u8={{u8v}}|u16={{u16v}}|cwrap={{cwv}}|utf8_len={{ulen}}"
    )


if __name__ == "__main__":
    main()
"""

    if target in ("ts", "js"):
        is_ts = target == "ts"
        type_hdr = (
            "type PairRecord = { left: number; right: number; active: boolean };\n"
            "type Event = { tag: \"idle\" } | { tag: \"value\"; payload: number };\n"
            "type I64Res = { ok: boolean; value: number };\n"
        ) if is_ts else ""
        fn_rc = "function bv2RangeCast(v: number, lo: number, hi: number): I64Res" if is_ts else "function bv2RangeCast(v, lo, hi)"
        fn_ff = "function bv2FiniteF64(op: number, lhs: number, rhs: number): I64Res" if is_ts else "function bv2FiniteF64(op, lhs, rhs)"
        fn_u8 = "function bv2NarrowShiftU8(lhs: number, rhs: number): number" if is_ts else "function bv2NarrowShiftU8(lhs, rhs)"
        fn_u16 = "function bv2NarrowShiftU16(lhs: number, rhs: number): number" if is_ts else "function bv2NarrowShiftU16(lhs, rhs)"
        fn_wl = "function bv2WhileBounded(limit: number, fuel: number): I64Res" if is_ts else "function bv2WhileBounded(limit, fuel)"
        fn_cw = f"function {cw_name}(a: number, b: number): number" if is_ts else f"function {cw_name}(a, b)"
        p_decl = f"const p: PairRecord = {{ left: {st_left}, right: {st_right}, active: {'true' if st_active else 'false'} }};" if is_ts else f"const p = {{ left: {st_left}, right: {st_right}, active: {'true' if st_active else 'false'} }};"
        ev_decl = f"const ev: Event = {{ tag: \"value\", payload: {en_payload} }};" if is_ts else f"const ev = {{ tag: \"value\", payload: {en_payload} }};"
        return f"""\
// bloodv2.ir.v2.rich target={target} (#14309 #14331 #14315 #14305)
{type_hdr}{fn_rc} {{
  return v < lo || v > hi ? {{ ok: false, value: 0 }} : {{ ok: true, value: v }};
}}
{fn_ff} {{
  if (!Number.isFinite(lhs) || !Number.isFinite(rhs)) return {{ ok: false, value: 0 }};
  let r = 0;
  if (op === 0) r = lhs + rhs;
  else if (op === 1) r = lhs - rhs;
  else if (op === 2) r = lhs * rhs;
  else {{ if (rhs === 0) return {{ ok: false, value: 0 }}; r = lhs / rhs; }}
  return Number.isFinite(r) ? {{ ok: true, value: r }} : {{ ok: false, value: 0 }};
}}
{fn_u8} {{
  return (((lhs & 0xff) {sh8_op} (rhs & 7)) & 0xff) >>> 0;
}}
{fn_u16} {{
  return (((lhs & 0xffff) {sh16_op} (rhs & 15)) & 0xffff) >>> 0;
}}
{fn_wl} {{
  let acc = 0;
  let i = 0;
  while (i < limit) {{
    if (fuel <= 0) return {{ ok: false, value: acc }};
    acc += i;
    i += 1;
    fuel -= 1;
  }}
  return {{ ok: true, value: acc }};
}}
{fn_cw} {{
  return {_cwrap_op_expr(cw_op)};
}}
{p_decl}
const stVal = p.active ? p.left + p.right : 0;
{ev_decl}
const enVal = ev.tag === "value" ? ev.payload : 0;
let forAcc = 0;
let ffuel = {f_fuel};
for (let i = {f_start}; i < {f_end}; i += {f_step}) {{
  if (ffuel <= 0) break;
  forAcc += i;
  ffuel -= 1;
}}
const wl = bv2WhileBounded({w_lim}, {w_fuel});
const wx = bv2WhileBounded({wx_lim}, {wx_fuel});
const rco = bv2RangeCast({int(rc_ok['value'])}, {int(rc_ok['min'])}, {int(rc_ok['max'])});
const rcb = bv2RangeCast({int(rc_bad['value'])}, {int(rc_bad['min'])}, {int(rc_bad['max'])});
const ffo = bv2FiniteF64({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r});
const ffb = bv2FiniteF64({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r});
const u8v = bv2NarrowShiftU8({int(ns8['lhs'])}, {int(ns8['rhs'])});
const u16v = bv2NarrowShiftU16({int(ns16['lhs'])}, {int(ns16['rhs'])});
const cwv = {cw_name}({cw_a}, {cw_b});
const msg = "{utf8_esc}";
const ulen = new TextEncoder().encode(msg).length;
const fStr = ffo.ok ? String(Number(ffo.value.toPrecision(6))) : "ERR";
console.log(
  `struct=${{stVal}}|enum=${{enVal}}|for=${{forAcc}}|while=${{wl.value}}|fuel_ok=${{wx.ok ? 1 : 0}}|` +
  `rc_ok=${{rco.ok ? rco.value : -1}}|rc_bad=${{rcb.ok ? 1 : 0}}|f_ok=${{fStr}}|f_bad=${{ffb.ok ? 1 : 0}}|` +
  `u8=${{u8v}}|u16=${{u16v}}|cwrap=${{cwv}}|utf8_len=${{ulen}}`
);
"""

    if target == "csharp":
        cw_cs = _pascal_case(cw_name)
        return f"""\
// bloodv2.ir.v2.rich target=csharp (#14309 #14331 #14315 #14305)
using System;
using System.Globalization;
using System.Text;

public readonly struct PairRecord {{
    public readonly long Left; public readonly long Right; public readonly bool Active;
    public PairRecord(long left, long right, bool active) {{ Left = left; Right = right; Active = active; }}
}}
public enum EventTag {{ Idle = 0, Value = 1 }}
public readonly struct EventItem {{
    public readonly EventTag Tag; public readonly long Payload;
    public EventItem(EventTag tag, long payload) {{ Tag = tag; Payload = payload; }}
}}
public static class Bv2IrV2Prog {{
    static (bool Ok, long Value) RangeCast(long v, long lo, long hi) => (v < lo || v > hi) ? (false, 0L) : (true, v);
    static (bool Ok, double Value) FiniteF64(int op, double lhs, double rhs) {{
        if (!double.IsFinite(lhs) || !double.IsFinite(rhs)) return (false, 0.0);
        double r;
        if (op == 0) r = lhs + rhs;
        else if (op == 1) r = lhs - rhs;
        else if (op == 2) r = lhs * rhs;
        else {{ if (rhs == 0.0) return (false, 0.0); r = lhs / rhs; }}
        return double.IsFinite(r) ? (true, r) : (false, 0.0);
    }}
    static ulong NarrowShiftU8(ulong lhs, ulong rhs) => ((lhs & 0xFFUL) {sh8_op} (int)(rhs & 7UL)) & 0xFFUL;
    static ulong NarrowShiftU16(ulong lhs, ulong rhs) => ((lhs & 0xFFFFUL) {sh16_op} (int)(rhs & 15UL)) & 0xFFFFUL;
    static (bool Ok, long Value) WhileBounded(long limit, long fuel) {{
        long acc = 0, i = 0;
        while (i < limit) {{
            if (fuel <= 0) return (false, acc);
            acc += i; i += 1; fuel -= 1;
        }}
        return (true, acc);
    }}
    public static long {cw_cs}(long a, long b) => {_cwrap_op_expr(cw_op)};
    public static void Main() {{
        var p = new PairRecord({st_left}L, {st_right}L, {'true' if st_active else 'false'});
        long stVal = p.Active ? (p.Left + p.Right) : 0L;
        var ev = new EventItem(EventTag.Value, {en_payload}L);
        long enVal = ev.Tag == EventTag.Value ? ev.Payload : 0L;
        long forAcc = 0, ffuel = {f_fuel}L;
        for (long i = {f_start}L; i < {f_end}L; i += {f_step}L) {{
            if (ffuel <= 0) break;
            forAcc += i; ffuel -= 1;
        }}
        var wl = WhileBounded({w_lim}L, {w_fuel}L);
        var wx = WhileBounded({wx_lim}L, {wx_fuel}L);
        var rco = RangeCast({int(rc_ok['value'])}L, {int(rc_ok['min'])}L, {int(rc_ok['max'])}L);
        var rcb = RangeCast({int(rc_bad['value'])}L, {int(rc_bad['min'])}L, {int(rc_bad['max'])}L);
        var ffo = FiniteF64({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r});
        var ffb = FiniteF64({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r});
        ulong u8v = NarrowShiftU8({int(ns8['lhs'])}UL, {int(ns8['rhs'])}UL);
        ulong u16v = NarrowShiftU16({int(ns16['lhs'])}UL, {int(ns16['rhs'])}UL);
        long cwv = {cw_cs}({cw_a}L, {cw_b}L);
        string msg = "{utf8_esc}";
        int ulen = Encoding.UTF8.GetByteCount(msg);
        string fStr = ffo.Ok ? ffo.Value.ToString("G6", CultureInfo.InvariantCulture) : "ERR";
        Console.WriteLine($"struct={{stVal}}|enum={{enVal}}|for={{forAcc}}|while={{wl.Value}}|fuel_ok={{(wx.Ok ? 1 : 0)}}|rc_ok={{(rco.Ok ? rco.Value : -1)}}|rc_bad={{(rcb.Ok ? 1 : 0)}}|f_ok={{fStr}}|f_bad={{(ffb.Ok ? 1 : 0)}}|u8={{u8v}}|u16={{u16v}}|cwrap={{cwv}}|utf8_len={{ulen}}");
    }}
}}
"""

    # java
    return f"""\
// bloodv2.ir.v2.rich target=java (#14309 #14331 #14315 #14305)
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;

public class {java_class_name} {{
    record PairRecord(long left, long right, boolean active) {{}}
    enum EventTag {{ IDLE, VALUE }}
    record EventItem(EventTag tag, long payload) {{}}
    record I64Res(boolean ok, long value) {{}}
    record F64Res(boolean ok, double value) {{}}

    static I64Res rangeCast(long v, long lo, long hi) {{
        return (v < lo || v > hi) ? new I64Res(false, 0L) : new I64Res(true, v);
    }}
    static F64Res finiteF64(int op, double lhs, double rhs) {{
        if (!Double.isFinite(lhs) || !Double.isFinite(rhs)) return new F64Res(false, 0.0);
        double r;
        if (op == 0) r = lhs + rhs;
        else if (op == 1) r = lhs - rhs;
        else if (op == 2) r = lhs * rhs;
        else {{ if (rhs == 0.0) return new F64Res(false, 0.0); r = lhs / rhs; }}
        return Double.isFinite(r) ? new F64Res(true, r) : new F64Res(false, 0.0);
    }}
    static long narrowShiftU8(long lhs, long rhs) {{
        return ((lhs & 0xFFL) {sh8_op} (rhs & 7L)) & 0xFFL;
    }}
    static long narrowShiftU16(long lhs, long rhs) {{
        return ((lhs & 0xFFFFL) {sh16_op} (rhs & 15L)) & 0xFFFFL;
    }}
    static I64Res whileBounded(long limit, long fuel) {{
        long acc = 0L, i = 0L;
        while (i < limit) {{
            if (fuel <= 0L) return new I64Res(false, acc);
            acc += i; i += 1L; fuel -= 1L;
        }}
        return new I64Res(true, acc);
    }}
    public static long {cw_name}(long a, long b) {{
        return {_cwrap_op_expr(cw_op)};
    }}
    public static void main(String[] args) {{
        PairRecord p = new PairRecord({st_left}L, {st_right}L, {'true' if st_active else 'false'});
        long stVal = p.active() ? (p.left() + p.right()) : 0L;
        EventItem ev = new EventItem(EventTag.VALUE, {en_payload}L);
        long enVal = (ev.tag() == EventTag.VALUE) ? ev.payload() : 0L;
        long forAcc = 0L, ffuel = {f_fuel}L;
        for (long i = {f_start}L; i < {f_end}L; i += {f_step}L) {{
            if (ffuel <= 0L) break;
            forAcc += i; ffuel -= 1L;
        }}
        I64Res wl = whileBounded({w_lim}L, {w_fuel}L);
        I64Res wx = whileBounded({wx_lim}L, {wx_fuel}L);
        I64Res rco = rangeCast({int(rc_ok['value'])}L, {int(rc_ok['min'])}L, {int(rc_ok['max'])}L);
        I64Res rcb = rangeCast({int(rc_bad['value'])}L, {int(rc_bad['min'])}L, {int(rc_bad['max'])}L);
        F64Res ffo = finiteF64({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r});
        F64Res ffb = finiteF64({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r});
        long u8v = narrowShiftU8({int(ns8['lhs'])}L, {int(ns8['rhs'])}L);
        long u16v = narrowShiftU16({int(ns16['lhs'])}L, {int(ns16['rhs'])}L);
        long cwv = {cw_name}({cw_a}L, {cw_b}L);
        String msg = "{utf8_esc}";
        int ulen = msg.getBytes(StandardCharsets.UTF_8).length;
        String fStr = ffo.ok() ? BigDecimal.valueOf(ffo.value()).stripTrailingZeros().toPlainString() : "ERR";
        System.out.println(
            "struct=" + stVal + "|enum=" + enVal + "|for=" + forAcc + "|while=" + wl.value() +
            "|fuel_ok=" + (wx.ok() ? 1 : 0) + "|rc_ok=" + (rco.ok() ? rco.value() : -1L) +
            "|rc_bad=" + (rcb.ok() ? 1 : 0) + "|f_ok=" + fStr + "|f_bad=" + (ffb.ok() ? 1 : 0) +
            "|u8=" + u8v + "|u16=" + u16v + "|cwrap=" + cwv + "|utf8_len=" + ulen
        );
    }}
}}
"""
