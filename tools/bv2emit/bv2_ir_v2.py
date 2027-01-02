#!/usr/bin/env python3
"""NXH-OSS-03: `BV2-IR v2` rich schema, validator, reference evaluator, and 20-target transpiler.

Selective clean-room parity from `anomalyco/blood`:
  - `#14309`: Checked `Scalar.range` casts (`range_cast` traps/returns `ok=false` out of `[min, max]`)
  - `#14331`: Finite IEEE-754 float guards (`finite_f64_op` rejects `NaN`/`±Inf` on operands & result)
  - `#14315`: `wasm32`-safe `u8`/`u16` narrow shift masks (`rhs & (width-1)` and result mask)
  - `#14305`: Transparent C wrapper rules (`abi == "c"`, `transparent is True`, zero hidden allocation)
  - `#14671` (`8cc3dcf`): Bare zero-field unit struct values (`struct Empty {}`) across all 20 targets
    (emitting `uint8_t _unit;` in C/C++ so C99/C17/C23 never hits empty-struct UB)
  - `#14678` (`0059213`): UTF-8 BOM (`\\ufeff` / `\\xef\\xbb\\xbf`) stripping and corrupt/NUL binary
    header refusal directly in `parse_bv2_ir_v2_bytes` / `validate_bv2_ir_v2`
  - `#14566` (`e4625fd`): Skip infeasible switch/match edges when matching on a statically known
    inline enum variant tag
  - `#14529` (`eee2212`): Retire trap latch cleanly on inline abort traps in `wasm32` / `wasm_wat`
    emission (`unreachable` followed by clean block termination)
  - `#14664` (`c6a8054`): Deterministic content-addressed SHA-256 `blob_id` pack/verify helpers
    (`pack_bv2_ir_v2_bundle` / `unpack_bv2_ir_v2_bundle`) failing closed on 1-byte corruption
  - `#13909` (`e3f285e`): `encode_json_str_with_options` supporting `escape_line_separators`,
    `escape_controls_unicode`, and `escape_del`
  - `#14769` (`ee377f2`): Reject ASCII DEL (`0x7F`) alongside C0 control chars in IR string guards
  - `#14770` (`79653fa`): `is_valid_lane_bits` / `checked_lane_u64` / `checked_set_lane_u64`
    enforcing power-of-two divisors of 64
  - `#14783` (`951093e`): Reject duplicate enum names and duplicate constant names during validation
  - `#14792` (`3014b34`): `wasm32`-safe scalar `f16` binary16 integer compares & NaN checks
  - `#14646` (`b38695c`): `check_no_nul_cstr`, `check_valid_section_id`, and `check_macho_reloc_addr`
  - `#14912` (`012adf0b`): reject duplicate JSON object keys in `parse_bv2_ir_v2_bytes` and `unpack_bv2_ir_v2_bundle`
  - `#15002` (`a6009670`): `check_macho_name16` rejecting NUL bytes and >16 UTF-8 byte Mach-O section/segment names
  - `#15252` (`286d010d`): cap cumulative materialized constant initializer bytes (`MAX_CONST_INIT_BYTES`) on direct-dict validation (duplicate struct/enum/constant names already rejected)
  - `#15280` (`ed1e82d5`): cap JSON/constant nesting depth at `MAX_CONST_DEPTH = 128` via iterative pre-parse guard in `parse_bv2_ir_v2_bytes` and `unpack_bv2_ir_v2_bundle` (preventing `RecursionError`)
  - `#15343` (`46f4534d`): refuse raw (`BC\xc0\xde`) and wrapper (`\xde\xc0\x17\x0b`) LLVM bitcode headers via `is_llvm_bitcode` and `BINARY_MAGIC_HEADERS`

Supports:
  - `struct` records (including 0-field unit structs per `#14671`)
  - tagged `enum` variants (discriminant tag + optional payload; static edge pruning per `#14566`)
  - fuel-bounded `while` and `for` loops (`max_fuel <= 1_000_000`)
  - checked `Scalar.range` casts (`#14309`)
  - finite IEEE-754 `f64` operations (`#14331`)
  - `wasm32`-safe `u8`/`u16` narrow shifts (`#14315`)
  - UTF-8 string constants (NUL-free, bounded length)
  - transparent C wrappers (`#14305`)
  - `@generated sha256:<hex>` drift-guard banners (`adapter_stamp.py` / `BV2-ENT-19`)

Transpiles cleanly to all 20 canonical `BV2-IR` targets (+ `js` plain-JS legacy alias):
  `rust`, `rust_nostd`, `c`, `c_freestanding`, `cpp`, `go`, `ts`, `python`, `java`, `csharp`,
  `zig`, `wgsl`, `sql`, `powershell`, `wat`, `glsl`, `llvm_ir`, `sh`, `awk`, `x86_64_asm`
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
from typing import Any

try:
    from . import adapter_stamp as _adapter_stamp
except ImportError:
    import adapter_stamp as _adapter_stamp

TARGETS = (
    "rust",
    "rust_nostd",
    "c",
    "c_freestanding",
    "cpp",
    "go",
    "ts",
    "python",
    "java",
    "csharp",
    "zig",
    "wgsl",
    "sql",
    "powershell",
    "wat",
    "glsl",
    "llvm_ir",
    "sh",
    "awk",
    "x86_64_asm",
)
ALL_TARGETS = TARGETS + ("js",)

IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}\Z")
BLOB_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
PRIMITIVE_TYPES = frozenset({"i64", "u8", "u16", "f64", "bool", "str"})
FLOAT_OPS = frozenset({"add", "sub", "mul", "div"})
CWRAP_OPS = frozenset({"add", "sub", "mul"})
SHIFT_DIRS = frozenset({"shl", "shr"})

MAX_FUEL = 1_000_000
MAX_STR_LEN = 4096
MAX_FIELDS = 32
MAX_VARIANTS = 32
MAX_IR_BYTES = 1_048_576
MAX_CONST_INIT_BYTES = MAX_IR_BYTES
MAX_CONST_DEPTH = 128
MAX_BUNDLE_BYTES = 2 * 1_048_576

UTF8_BOM_BYTES = b"\xef\xbb\xbf"
UTF8_BOM_STR = "\ufeff"
BUNDLE_SCHEMA = "bloodv2.ir.v2.bundle"
BLOB_ID_PREFIX = "sha256:"

LLVM_BITCODE_MAGICS: tuple[bytes, ...] = (
    b"BC\xc0\xde",
    b"\xde\xc0\x17\x0b",
)

BINARY_MAGIC_HEADERS: tuple[tuple[bytes, str], ...] = (
    (b"\x00\x00\xfe\xff", "UTF-32 BE BOM"),
    (b"\xff\xfe\x00\x00", "UTF-32 LE BOM"),
    (b"\xfe\xff", "UTF-16 BE BOM"),
    (b"\xff\xfe", "UTF-16 LE BOM"),
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "PE/COFF binary"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"PK\x05\x06", "empty ZIP archive"),
    (b"\x1f\x8b", "gzip archive"),
    (b"\x00asm", "WebAssembly binary"),
    (b"BC\xc0\xde", "LLVM bitcode"),
    (b"\xde\xc0\x17\x0b", "LLVM bitcode wrapper"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"\xca\xfe\xba\xbe", "Mach-O/Java class binary"),
)

_COMMENT_PREFIX_MAP: dict[str, str] = {
    "rust": "//",
    "rust_nostd": "//",
    "c": "/*",
    "c_freestanding": "//",
    "cpp": "//",
    "go": "//",
    "ts": "//",
    "js": "//",
    "python": "#",
    "java": "//",
    "csharp": "//",
    "zig": "//",
    "wgsl": "//",
    "sql": "--",
    "powershell": "#",
    "wat": ";;",
    "glsl": "//",
    "llvm_ir": ";",
    "sh": "#",
    "awk": "#",
    "x86_64_asm": "#",
}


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
        if (cp < 0x20 and ch not in ("\n", "\r", "\t")) or cp == 0x7F:
            raise ValueError(f"{label} contains forbidden control char U+{cp:04X}")
    return val


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON numeric constant rejected (#14331): {token!r}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """#14912: fail closed on duplicate JSON object keys instead of last-key-wins."""
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON object key rejected (#14912): {key!r}")
        out[key] = val
    return out


def is_llvm_bitcode(raw: bytes | bytearray | memoryview) -> bool:
    """#15343: True iff `raw` starts with 4-byte raw or wrapper LLVM bitcode magic."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError(f"is_llvm_bitcode expects bytes, got {type(raw).__name__}")
    head = bytes(raw[:4])
    return len(head) == 4 and head in LLVM_BITCODE_MAGICS


def check_json_nesting_depth(text: str, max_depth: int = MAX_CONST_DEPTH) -> None:
    """#15280: iterative pre-parse JSON container nesting cap preventing RecursionError."""
    if not isinstance(text, str):
        raise ValueError(f"check_json_nesting_depth expects str, got {type(text).__name__}")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError(f"max_depth must be a positive integer, got {max_depth!r}")
    depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise ValueError(
                    f"JSON nesting depth exceeds MAX_CONST_DEPTH={max_depth} (#15280)"
                )
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON closing delimiter (#15280)")


def _check_raw_binary_header_and_nul(data: bytes) -> bytes:
    """#14678: refuse corrupt/binary headers & NUL bytes, strip single leading UTF-8 BOM."""
    if not data:
        raise ValueError("empty BV2-IR v2 payload (#14678)")
    if len(data) > MAX_IR_BYTES:
        raise ValueError(f"BV2-IR v2 payload exceeds MAX_IR_BYTES={MAX_IR_BYTES}")
    for magic, label in BINARY_MAGIC_HEADERS:
        if data.startswith(magic):
            raise ValueError(f"refused corrupt/binary header ({label}) in BV2-IR v2 input (#14678)")
    if data.startswith(UTF8_BOM_BYTES):
        data = data[len(UTF8_BOM_BYTES):]
        if not data:
            raise ValueError("empty BV2-IR v2 payload after stripping UTF-8 BOM (#14678)")
        for magic, label in BINARY_MAGIC_HEADERS:
            if data.startswith(magic):
                raise ValueError(f"refused corrupt/binary header ({label}) after UTF-8 BOM (#14678)")
    if b"\x00" in data:
        raise ValueError("refused NUL byte in corrupt/binary BV2-IR v2 input (#14678)")
    return data


def _check_str_header_and_nul(text: str, label: str, *, strip_bom: bool = True) -> str:
    """#14678: strip single leading UTF-8 BOM char and refuse NUL/binary header signatures."""
    if "\x00" in text:
        raise ValueError(f"{label} contains forbidden NUL byte (#14678)")
    if strip_bom and text.startswith(UTF8_BOM_STR):
        text = text[1:]
    if text.startswith(("\x7fELF", "MZ", "\x89PNG", "%PDF-", "PK\x03\x04", "PK\x05\x06", UTF8_BOM_STR)):
        raise ValueError(f"{label} starts with corrupt/binary header or double BOM (#14678)")
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError(f"{label} contains invalid UTF-16 surrogate (#14678)")
        if (cp < 0x20 and ch not in ("\n", "\r", "\t")) or cp == 0x7F:
            raise ValueError(f"{label} contains forbidden control char U+{cp:04X} (#14678)")
    return text


def parse_bv2_ir_v2_bytes(raw: bytes | bytearray | memoryview) -> dict[str, Any]:
    """#14678: strip UTF-8 BOM, refuse corrupt/NUL binary headers, decode JSON, and validate."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError(f"parse_bv2_ir_v2_bytes expects bytes, got {type(raw).__name__}")
    stripped = _check_raw_binary_header_and_nul(bytes(raw))
    try:
        text = stripped.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 in BV2-IR v2 payload (#14678): {exc}") from exc
    text = _check_str_header_and_nul(text, "bv2_ir_v2_bytes", strip_bom=False)
    check_json_nesting_depth(text)
    try:
        doc = json.loads(
            text,
            parse_constant=_reject_non_finite_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed JSON in BV2-IR v2 payload (#14678): {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError("BV2-IR v2 JSON root must be an object")
    validate_bv2_ir_v2(doc)
    return doc


def _validate_doc_dict(doc: dict[str, Any]) -> None:
    raw_schema = doc.get("schema")
    if isinstance(raw_schema, str):
        schema = _check_str_header_and_nul(raw_schema, "schema")
    else:
        schema = raw_schema
    if schema not in ("bloodv2.ir.v2.rich", "bloodv2.ir.v2"):
        raise ValueError(f"unsupported BV2-IR v2 schema: {doc.get('schema')!r}")

    raw_mod = doc.get("module")
    if isinstance(raw_mod, str):
        mod_name = _check_str_header_and_nul(raw_mod, "module")
    else:
        mod_name = raw_mod
    _check_ident(mod_name, "module")

    structs = doc.get("structs", [])
    if not isinstance(structs, list) or not structs:
        raise ValueError("structs must be a non-empty list")
    struct_names: set[str] = set()
    for st in structs:
        if not isinstance(st, dict):
            raise ValueError("struct entry must be an object")
        sname = _check_ident(st.get("name"), "struct")
        if sname in struct_names:
            raise ValueError(f"duplicate struct name: {sname!r}")
        struct_names.add(sname)
        fields = st.get("fields", [])
        # #14671: permit bare zero-field unit structs (0..MAX_FIELDS).
        if not isinstance(fields, list) or len(fields) > MAX_FIELDS:
            raise ValueError(f"struct fields must have 0..{MAX_FIELDS} entries")
        seen: set[str] = set()
        for f in fields:
            if not isinstance(f, dict):
                raise ValueError("struct field entry must be an object")
            fname = _check_ident(f.get("name"), "field")
            if fname in seen:
                raise ValueError(f"duplicate struct field: {fname!r}")
            seen.add(fname)
            if f.get("type") not in PRIMITIVE_TYPES:
                raise ValueError(f"unsupported field type: {f.get('type')!r}")
        if "init" in st and st["init"] is not None:
            init = st["init"]
            if not isinstance(init, dict):
                raise ValueError(f"struct.{sname}.init must be an object")
            if len(fields) == 0 and init:
                raise ValueError(f"unit struct {sname!r} must have empty init object (#14671)")

    enums = doc.get("enums", [])
    if not isinstance(enums, list) or not enums:
        raise ValueError("enums must be a non-empty list")
    enum_names: set[str] = set()
    for en in enums:
        if not isinstance(en, dict):
            raise ValueError("enum entry must be an object")
        ename = _check_ident(en.get("name"), "enum")
        if ename in enum_names:
            raise ValueError(f"duplicate enum name: {ename!r} (#14783)")
        enum_names.add(ename)
        variants = en.get("variants", [])
        if not isinstance(variants, list) or not variants or len(variants) > MAX_VARIANTS:
            raise ValueError(f"enum variants must have 1..{MAX_VARIANTS} entries")
        vnames: set[str] = set()
        tags: set[int] = set()
        for v in variants:
            if not isinstance(v, dict):
                raise ValueError("enum variant entry must be an object")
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
        active_v = next(v for v in variants if v["name"] == en["sample_variant"])
        if active_v.get("payload_type") in ("i64", "u8", "u16"):
            _check_int(en.get("sample_payload"), f"enum.{en['name']}.sample_payload")

    const_names: set[str] = set()
    const_init_bytes = 0
    for c in doc.get("constants", []):
        if not isinstance(c, dict):
            raise ValueError("constant entry must be an object")
        cname = _check_ident(c.get("name"), "constant")
        if cname in const_names:
            raise ValueError(f"duplicate constant name: {cname!r} (#14783)")
        const_names.add(cname)
        ctype = c.get("type")
        if ctype == "str":
            val = _validate_utf8_str(c.get("value"), f"constant.{c['name']}")
            const_init_bytes += len(val.encode("utf-8"))
        elif ctype in ("i64", "u8", "u16"):
            _check_int(c.get("value"), f"constant.{c['name']}")
            const_init_bytes += {"i64": 8, "u16": 2, "u8": 1}[ctype]
        elif ctype == "f64":
            _check_finite_float(c.get("value"), f"constant.{c['name']}")
            const_init_bytes += 8
        elif ctype == "bool":
            if not isinstance(c.get("value"), bool):
                raise ValueError(f"constant.{c['name']} must be bool")
            const_init_bytes += 1
        else:
            raise ValueError(f"unsupported constant type: {ctype!r}")
        if const_init_bytes > MAX_CONST_INIT_BYTES:
            raise ValueError(
                f"cumulative constant initializer bytes {const_init_bytes} "
                f"exceed MAX_CONST_INIT_BYTES={MAX_CONST_INIT_BYTES} (#15252)"
            )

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


def validate_bv2_ir_v2(doc: dict[str, Any] | bytes | bytearray | memoryview | str) -> None:
    """Validate a `BV2-IR v2` dict, UTF-8/BOM JSON bytes, or UTF-8/BOM JSON string (#14678)."""
    if isinstance(doc, (bytes, bytearray, memoryview)):
        parse_bv2_ir_v2_bytes(doc)
        return
    if isinstance(doc, str):
        cleaned = _check_str_header_and_nul(doc, "bv2_ir_v2_str")
        parse_bv2_ir_v2_bytes(cleaned.encode("utf-8"))
        return
    if not isinstance(doc, dict):
        raise ValueError("IR document must be an object")
    _validate_doc_dict(doc)


def resolve_static_enum_edges(enum_spec: dict[str, Any]) -> dict[str, Any]:
    """#14566: return reachable variant edge and pruned infeasible switch/match edges."""
    target_name = enum_spec["sample_variant"]
    variants = enum_spec["variants"]
    active = next(v for v in variants if v["name"] == target_name)
    pruned = [v["name"] for v in variants if v["name"] != target_name]
    return {
        "enum": enum_spec["name"],
        "active_variant": active,
        "reachable": [active],
        "pruned_edges": pruned,
    }


def emit_wat_abort_trap(
    latch_name: str = "$trap_latch",
    block_name: str = "$bv2_abort_blk",
) -> str:
    """#14529: emit WAT inline abort trap retiring trap latch before clean block termination."""
    if not re.fullmatch(r"\$[a-z][a-z0-9_]{0,62}\Z", latch_name):
        raise ValueError(f"invalid WAT latch_name: {latch_name!r}")
    if not re.fullmatch(r"\$[a-z][a-z0-9_]{0,62}\Z", block_name):
        raise ValueError(f"invalid WAT block_name: {block_name!r}")
    return (
        f"    (block {block_name}\n"
        f"      (if (local.get {latch_name})\n"
        f"        (then\n"
        f"          (local.set {latch_name} (i32.const 0))\n"
        f"          (unreachable))))"
    )


def encode_json_str_with_options(
    text: str,
    *,
    escape_line_separators: bool = False,
    escape_controls_unicode: bool = False,
    escape_del: bool = False,
) -> str:
    """#13909: JSON-encode `text` with optional U+2028/U+2029, C0 `\\u00xx`, and DEL escapes."""
    if not isinstance(text, str):
        raise ValueError(f"encode_json_str_with_options expects str, got {type(text).__name__}")
    out: list[str] = ['"']
    for ch in text:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp < 0x20:
            if escape_controls_unicode:
                out.append(f"\\u{cp:04x}")
            elif ch == "\b":
                out.append("\\b")
            elif ch == "\f":
                out.append("\\f")
            elif ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            else:
                out.append(f"\\u{cp:04x}")
        elif cp == 0x7F and escape_del:
            out.append("\\u007f")
        elif cp in (0x2028, 0x2029) and escape_line_separators:
            out.append(f"\\u{cp:04x}")
        elif 0xD800 <= cp <= 0xDFFF:
            raise ValueError(f"invalid UTF-16 surrogate U+{cp:04X} in JSON string")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def is_valid_lane_bits(lane_bits: int) -> bool:
    """#14770: True iff `lane_bits` is a power-of-two divisor of 64 (1, 2, 4, 8, 16, 32, 64)."""
    if isinstance(lane_bits, bool) or not isinstance(lane_bits, int):
        return False
    return lane_bits != 0 and lane_bits <= 64 and (lane_bits & (lane_bits - 1)) == 0


def checked_lane_u64(words: list[int] | tuple[int, ...], lane_bits: int, lane: int) -> int:
    """#14770: read lane from a 256-bit (4 x u64) register; return 0 on invalid width/index."""
    if len(words) != 4 or not is_valid_lane_bits(lane_bits):
        return 0
    if isinstance(lane, bool) or not isinstance(lane, int) or lane < 0:
        return 0
    off = lane * lane_bits
    if off >= 256:
        return 0
    w = off // 64
    sh = off % 64
    mask = 0xFFFFFFFFFFFFFFFF if lane_bits == 64 else (1 << lane_bits) - 1
    return (int(words[w]) >> sh) & mask


def checked_set_lane_u64(
    words: list[int] | tuple[int, ...],
    lane_bits: int,
    lane: int,
    val: int,
) -> list[int]:
    """#14770: write lane inside a 256-bit (4 x u64) register; return copy unchanged if invalid."""
    out = [int(x) & 0xFFFFFFFFFFFFFFFF for x in words]
    if len(out) != 4 or not is_valid_lane_bits(lane_bits):
        return out
    if isinstance(lane, bool) or not isinstance(lane, int) or lane < 0:
        return out
    if isinstance(val, bool) or not isinstance(val, int):
        return out
    off = lane * lane_bits
    if off >= 256:
        return out
    w = off // 64
    sh = off % 64
    mask = 0xFFFFFFFFFFFFFFFF if lane_bits == 64 else (1 << lane_bits) - 1
    out[w] = (out[w] & ~(mask << sh)) | ((val & mask) << sh)
    return out


def check_no_nul_cstr(name: str, label: str = "symbol") -> str:
    """#14646: reject NUL bytes and invalid UTF-8 surrogates in object/DWARF C-string names."""
    if not isinstance(name, str):
        raise ValueError(f"{label} must be a string (#14646)")
    if "\x00" in name:
        raise ValueError(f"{label} contains forbidden NUL byte (#14646)")
    try:
        name.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} is not valid UTF-8 (#14646): {exc}") from exc
    return name


def check_valid_section_id(sec_id: int, num_sections: int) -> int:
    """#14646: validate 0-based object section index before mutating section tables."""
    if isinstance(sec_id, bool) or not isinstance(sec_id, int):
        raise ValueError(f"invalid section id: {sec_id!r} (#14646)")
    if isinstance(num_sections, bool) or not isinstance(num_sections, int) or num_sections < 0:
        raise ValueError(f"invalid num_sections: {num_sections!r} (#14646)")
    if not (0 <= sec_id < num_sections):
        raise ValueError(f"invalid section id {sec_id} for {num_sections} sections (#14646)")
    return sec_id


def check_macho_reloc_addr(addr: int) -> int:
    """#14646: cap Mach-O `r_address` to non-negative signed 32-bit (reject bit 31 R_SCATTERED)."""
    if isinstance(addr, bool) or not isinstance(addr, int):
        raise ValueError(f"invalid Mach-O r_address: {addr!r} (#14646)")
    if not (0 <= addr <= 0x7FFFFFFF):
        raise ValueError(f"Mach-O r_address out of signed 31-bit bounds: {addr:#x} (#14646)")
    return addr


MACHO_NAME16_MAX = 16


def check_macho_name16(name: str, label: str = "macho_name") -> str:
    """#15002: reject NUL bytes, invalid UTF-8, and >16 UTF-8 byte Mach-O section/segment names."""
    checked = check_no_nul_cstr(name, label)
    if len(checked.encode("utf-8")) > MACHO_NAME16_MAX:
        raise ValueError(
            f"{label} exceeds Mach-O {MACHO_NAME16_MAX}-byte name limit (#15002): {checked!r}"
        )
    return checked


def _check_f16_bits(bits: int, label: str) -> int:
    if isinstance(bits, bool) or not isinstance(bits, int) or not (0 <= bits <= 0xFFFF):
        raise ValueError(f"{label} must be 16-bit integer 0..0xFFFF (#14792), got {bits!r}")
    return bits


def f16_bits_is_nan(bits: int) -> bool:
    """#14792: pure integer binary16 NaN test avoiding `fcmp half` on `wasm32`."""
    return (_check_f16_bits(bits, "f16_bits") & 0x7FFF) > 0x7C00


def eval_f16_icmp_cmp(lhs_bits: int, rhs_bits: int, op: str) -> bool:
    """#14792: lower scalar binary16 comparisons to integer arithmetic (no `fcmp half`)."""
    a = _check_f16_bits(lhs_bits, "lhs_bits")
    b = _check_f16_bits(rhs_bits, "rhs_bits")
    if op not in ("eq", "ne", "lt", "le", "gt", "ge"):
        raise ValueError(f"unsupported f16 comparison op: {op!r} (#14792)")
    if (a & 0x7FFF) > 0x7C00 or (b & 0x7FFF) > 0x7C00:
        return op == "ne"
    ka = -(a & 0x7FFF) if (a & 0x8000) else (a & 0x7FFF)
    kb = -(b & 0x7FFF) if (b & 0x8000) else (b & 0x7FFF)
    if op == "eq":
        return ka == kb
    if op == "ne":
        return ka != kb
    if op == "lt":
        return ka < kb
    if op == "le":
        return ka <= kb
    if op == "gt":
        return ka > kb
    return ka >= kb


def emit_wat_f16_is_nan_i16(val_local: str = "$x") -> str:
    """#14792: emit `wasm32`-safe integer NaN check for a binary16 lane stored in an `i32` local."""
    if not re.fullmatch(r"\$[a-z][a-z0-9_]{0,62}\Z", val_local):
        raise ValueError(f"invalid WAT local name: {val_local!r}")
    return f"(i32.gt_u (i32.and (local.get {val_local}) (i32.const 0x7fff)) (i32.const 0x7c00))"


def canonical_ir_v2_bytes(doc: dict[str, Any] | bytes | bytearray | memoryview) -> bytes:
    """Return canonical deterministic UTF-8 JSON bytes for a validated `BV2-IR v2` module."""
    if isinstance(doc, (bytes, bytearray, memoryview)):
        normalized = parse_bv2_ir_v2_bytes(doc)
    else:
        validate_bv2_ir_v2(doc)
        normalized = doc
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def pack_bv2_ir_v2_bundle(doc: dict[str, Any] | bytes | bytearray | memoryview) -> dict[str, Any]:
    """#14664: pack a validated `BV2-IR v2` module into a SHA-256 content-addressed bundle."""
    payload = canonical_ir_v2_bytes(doc)
    digest = hashlib.sha256(payload).hexdigest()
    return {
        "schema": BUNDLE_SCHEMA,
        "blob_id": f"{BLOB_ID_PREFIX}{digest}",
        "size_bytes": len(payload),
        "payload_b64": base64.b64encode(payload).decode("ascii"),
    }


def unpack_bv2_ir_v2_bundle(
    bundle: dict[str, Any] | bytes | bytearray | memoryview | str,
) -> dict[str, Any]:
    """#14664: verify SHA-256 `blob_id` & canonical bytes; fail closed on 1-byte corruption."""
    obj: Any
    if isinstance(bundle, (bytes, bytearray, memoryview)):
        raw = bytes(bundle)
        if not raw or len(raw) > MAX_BUNDLE_BYTES:
            raise ValueError("bundle byte size out of bounds (#14664)")
        raw = _check_raw_binary_header_and_nul(raw)
        try:
            text = _check_str_header_and_nul(raw.decode("utf-8", errors="strict"), "bundle", strip_bom=False)
            check_json_nesting_depth(text)
            obj = json.loads(
                text,
                parse_constant=_reject_non_finite_constant,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"corrupt bundle JSON (#14664): {exc}") from exc
    elif isinstance(bundle, str):
        text = _check_str_header_and_nul(bundle, "bundle")
        if len(text.encode("utf-8")) > MAX_BUNDLE_BYTES:
            raise ValueError("bundle string size out of bounds (#14664)")
        check_json_nesting_depth(text)
        try:
            obj = json.loads(
                text,
                parse_constant=_reject_non_finite_constant,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except json.JSONDecodeError as exc:
            raise ValueError(f"corrupt bundle JSON (#14664): {exc}") from exc
    else:
        obj = bundle

    if not isinstance(obj, dict):
        raise ValueError("bundle must be a JSON object (#14664)")
    if obj.get("schema") != BUNDLE_SCHEMA:
        raise ValueError(f"unsupported bundle schema: {obj.get('schema')!r} (#14664)")
    blob_id = obj.get("blob_id")
    if not isinstance(blob_id, str) or not BLOB_ID_RE.fullmatch(blob_id):
        raise ValueError(f"invalid bundle blob_id: {blob_id!r} (#14664)")
    size_bytes = obj.get("size_bytes")
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or not (0 < size_bytes <= MAX_IR_BYTES):
        raise ValueError(f"invalid bundle size_bytes: {size_bytes!r} (#14664)")
    payload_b64 = obj.get("payload_b64")
    max_b64_len = (MAX_IR_BYTES * 4) // 3 + 4
    if not isinstance(payload_b64, str) or not payload_b64 or len(payload_b64) > max_b64_len:
        raise ValueError("invalid or oversized bundle payload_b64 (#14664)")
    try:
        payload_bytes = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise ValueError(f"corrupt base64 in bundle payload (#14664): {exc}") from exc
    if base64.b64encode(payload_bytes).decode("ascii") != payload_b64:
        raise ValueError("non-canonical base64 padding bits in bundle payload (#14664)")
    if len(payload_bytes) != size_bytes:
        raise ValueError(
            f"bundle size_bytes mismatch: expected {size_bytes}, got {len(payload_bytes)} (#14664)"
        )
    actual_blob_id = f"{BLOB_ID_PREFIX}{hashlib.sha256(payload_bytes).hexdigest()}"
    if not hmac.compare_digest(actual_blob_id, blob_id):
        raise ValueError("bundle blob_id SHA-256 mismatch: payload corruption detected (#14664)")
    doc = parse_bv2_ir_v2_bytes(payload_bytes)
    if canonical_ir_v2_bytes(doc) != payload_bytes:
        raise ValueError("bundle payload is not in canonical JSON form (#14664)")
    return doc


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


def _primary_struct_state(doc: dict[str, Any]) -> tuple[dict[str, Any], int, int, bool, bool]:
    st0 = doc["structs"][0]
    fields = st0.get("fields", [])
    if not fields:
        return st0, 0, 0, False, True
    init = st0.get("init") or {}
    left = int(init.get("left", 0))
    right = int(init.get("right", 0))
    active = bool(init.get("active", True))
    return st0, left, right, active, False


def _unit_structs(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [st for st in doc.get("structs", []) if not st.get("fields")]


def _primary_str_value(doc: dict[str, Any]) -> str:
    for c in doc.get("constants", []):
        if c.get("type") == "str":
            return str(c.get("value", ""))
    return ""


def eval_bv2_ir_v2(doc: dict[str, Any]) -> dict[str, Any]:
    """Deterministic Python reference evaluator matching all 20 transpiler targets (+ `js`)."""
    validate_bv2_ir_v2(doc)
    st0, st_left, st_right, st_active, st_is_unit = _primary_struct_state(doc)
    if st_is_unit:
        st_val = 0
    else:
        st_init = st0.get("init") or {}
        if "left" in st_init and "right" in st_init and "active" in st_init:
            st_val = st_left + st_right if st_active else 0
        else:
            st_val = sum(
                int(st_init.get(f["name"], 0))
                for f in st0["fields"]
                if f["type"] in ("i64", "u8", "u16")
            )

    en0 = doc["enums"][0]
    edge_info = resolve_static_enum_edges(en0)
    active_v = edge_info["active_variant"]
    en_val = int(en0.get("sample_payload", 0)) if active_v.get("payload_type") is not None else 0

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

    utf8_len = len(_primary_str_value(doc).encode("utf-8"))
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


def _escape_hex_bytes(raw: bytes, *, upper: bool = False) -> str:
    out: list[str] = []
    for b in raw:
        if 0x20 <= b <= 0x7E and b not in (0x22, 0x5C):
            out.append(chr(b))
        else:
            out.append(f"\\{b:02X}" if upper else f"\\{b:02x}")
    return "".join(out)


def _escape_c_hex_bytes(raw: bytes) -> str:
    return ", ".join(f"0x{b:02x}U" for b in raw) if raw else "0x00U"


def _escape_ps_str(s: str) -> str:
    """PowerShell 5.1/7+ injection-safe & CP1252-safe string expression."""
    if not s:
        return "''"
    parts: list[str] = []
    ascii_buf: list[str] = []

    def _flush() -> None:
        if ascii_buf:
            chunk = "".join(ascii_buf).replace("'", "''")
            parts.append(f"'{chunk}'")
            ascii_buf.clear()

    for ch in s:
        cp = ord(ch)
        if 0x20 <= cp <= 0x7E:
            ascii_buf.append(ch)
        elif cp == 0x0A:
            _flush()
            parts.append("[char]10")
        elif cp == 0x0D:
            _flush()
            parts.append("[char]13")
        elif cp == 0x09:
            _flush()
            parts.append("[char]9")
        elif cp <= 0xFFFF:
            _flush()
            parts.append(f"[char]0x{cp:04x}")
        else:
            _flush()
            parts.append(f"[char]::ConvertFromUtf32(0x{cp:x})")
    _flush()
    return "(" + " + ".join(parts) + ")" if len(parts) > 1 else parts[0]


def _escape_sh_single(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def _op_sym(op: str) -> str:
    return {"add": "+", "sub": "-", "mul": "*", "div": "/"}[op]


def _float_op_code(op: str) -> int:
    return {"add": 0, "sub": 1, "mul": 2, "div": 3}[op]


def _cwrap_op_expr(op: str, a: str = "a", b: str = "b") -> str:
    return f"{a} {_op_sym(op)} {b}"


def _pascal_case(name: str) -> str:
    return "".join(p.capitalize() for p in name.split("_") if p)


def _c_unit_struct_defs(units: list[dict[str, Any]]) -> str:
    # #14671: dummy uint8_t _unit; prevents empty-struct UB in C99/C17/C23.
    return "".join(
        f"typedef struct {{ uint8_t _unit; }} {_pascal_case(u['name'])}; /* unit struct #14671 */\n"
        for u in units
    )


def _c_unit_struct_inits(units: list[dict[str, Any]]) -> str:
    return "".join(
        f"    {_pascal_case(u['name'])} bv2_unit_{u['name']} = {{ 0U }}; (void)bv2_unit_{u['name']};\n"
        for u in units
    )


def _cpp_unit_struct_defs(units: list[dict[str, Any]]) -> str:
    return "".join(
        f"struct {_pascal_case(u['name'])} {{ uint8_t _unit{{0}}; }}; // unit struct #14671\n"
        for u in units
    )


def _cpp_unit_struct_inits(units: list[dict[str, Any]]) -> str:
    return "".join(
        f"    {_pascal_case(u['name'])} bv2_unit_{u['name']}{{}}; (void)bv2_unit_{u['name']};\n"
        for u in units
    )


def _emit_bv2_ir_v2_body(doc: dict[str, Any], target: str, *, java_class_name: str) -> str:
    st0, st_left, st_right, st_active, st_is_unit = _primary_struct_state(doc)
    units = _unit_structs(doc)
    en0 = doc["enums"][0]
    edge_info = resolve_static_enum_edges(en0)
    active_v = edge_info["active_variant"]
    active_name = active_v["name"]
    active_tag = int(active_v["tag"])
    active_pascal = _pascal_case(active_name)
    active_upper = active_name.upper()
    pruned_edges = edge_info["pruned_edges"]
    pruned_note = ", ".join(pruned_edges) if pruned_edges else "none"
    en_has_payload = active_v.get("payload_type") is not None
    en_payload = int(en0.get("sample_payload", 0)) if en_has_payload else 0

    raw_msg = _primary_str_value(doc)
    msg_bytes = raw_msg.encode("utf-8")
    msg_byte_len = len(msg_bytes)
    utf8_esc = _escape_str(raw_msg)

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
    enum_enum_entries_c = ", ".join(f"EVT_{v['name'].upper()} = {int(v['tag'])}" for v in en0["variants"])
    enum_enum_entries_cpp = ", ".join(f"{_pascal_case(v['name'])} = {int(v['tag'])}" for v in en0["variants"])
    enum_entries_rust = "\n".join(
        f"    {_pascal_case(v['name'])}(i64)," if v.get("payload_type") is not None else f"    {_pascal_case(v['name'])},"
        for v in en0["variants"]
    )
    rs_ev_ctor = f"Event::{active_pascal}({en_payload})" if en_has_payload else f"Event::{active_pascal}"
    rs_ev_pat = f"Event::{active_pascal}(v) => v" if en_has_payload else f"Event::{active_pascal} => 0"
    if len(en0["variants"]) > 1:
        rs_en_expr = (
            f"if let Event::{active_pascal}(v) = ev {{ v }} else {{ 0 }}"
            if en_has_payload
            else f"if matches!(ev, Event::{active_pascal}) {{ 0 }} else {{ 0 }}"
        )
    else:
        rs_en_expr = f"match ev {{ {rs_ev_pat} }}"

    c_pair_init = "0" if st_is_unit else f"p.active ? (p.left + p.right) : 0"
    c_pair_decl = "" if st_is_unit else f"    PairRecord p = {{ {st_left}LL, {st_right}LL, {'true' if st_active else 'false'} }};\n"
    c_en_assign = "ev.payload" if en_has_payload else "0"
    cpp_pair_decl = "" if st_is_unit else f"    PairRecord p{{ {st_left}LL, {st_right}LL, {'true' if st_active else 'false'} }};\n"
    non_unit_c_pair = "typedef struct { int64_t left; int64_t right; bool active; } PairRecord;\n"
    non_unit_cpp_pair = "struct PairRecord { int64_t left; int64_t right; bool active; };\n"

    flags = "(#14309 #14331 #14315 #14305 #14671 #14678 #14566 #14529 #14664)"

    if target == "c":
        return f"""\
/* bloodv2.ir.v2.rich target=c {flags} */
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

{non_unit_c_pair}{_c_unit_struct_defs(units)}typedef enum {{ {enum_enum_entries_c} }} EventTag;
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
{c_pair_decl}{_c_unit_struct_inits(units)}    int64_t st_val = {c_pair_init};
    /* #14566 pruned infeasible switch edge(s): {pruned_note} */
    Event ev = {{ EVT_{active_upper}, {en_payload}LL }};
    int64_t en_val = 0;
    switch (ev.tag) {{
        case EVT_{active_upper}: en_val = {c_en_assign}; break;
        default: en_val = 0; break;
    }}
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

    if target == "c_freestanding":
        return f"""\
// bloodv2.ir.v2.rich target=c_freestanding {flags}
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

{non_unit_c_pair}{_c_unit_struct_defs(units)}typedef enum {{ {enum_enum_entries_c} }} EventTag;
typedef struct {{ EventTag tag; int64_t payload; }} Event;
typedef struct {{ bool ok; int64_t value; }} Bv2I64Result;
typedef struct {{ bool ok; double value; }} Bv2F64Result;
typedef struct {{
    int64_t st_val;
    int64_t en_val;
    int64_t for_acc;
    int64_t while_acc;
    int fuel_ok;
    int64_t rc_ok;
    int rc_bad;
    double f_ok;
    int f_bad;
    uint64_t u8v;
    uint64_t u16v;
    int64_t cwrap;
    size_t utf8_len;
}} Bv2Summary;

static bool bv2_f64_is_finite(double x) {{
    union {{ double d; uint64_t u; }} bits;
    bits.d = x;
    return ((bits.u >> 52) & 0x7FFULL) != 0x7FFULL;
}}

static Bv2I64Result bv2_range_cast(int64_t v, int64_t lo, int64_t hi) {{
    if (v < lo || v > hi) return (Bv2I64Result){{ false, 0 }};
    return (Bv2I64Result){{ true, v }};
}}

static Bv2F64Result bv2_finite_f64(int op, double lhs, double rhs) {{
    if (!bv2_f64_is_finite(lhs) || !bv2_f64_is_finite(rhs)) return (Bv2F64Result){{ false, 0.0 }};
    double r = 0.0;
    if (op == 0) r = lhs + rhs;
    else if (op == 1) r = lhs - rhs;
    else if (op == 2) r = lhs * rhs;
    else {{ if (rhs == 0.0) return (Bv2F64Result){{ false, 0.0 }}; r = lhs / rhs; }}
    if (!bv2_f64_is_finite(r)) return (Bv2F64Result){{ false, 0.0 }};
    return (Bv2F64Result){{ true, r }};
}}

static uint64_t bv2_narrow_shift_u8(uint64_t lhs, uint64_t rhs) {{
    return (((lhs & 0xFFULL) {sh8_op} (rhs & 7ULL)) & 0xFFULL);
}}

static uint64_t bv2_narrow_shift_u16(uint64_t lhs, uint64_t rhs) {{
    return (((lhs & 0xFFFFULL) {sh16_op} (rhs & 15ULL)) & 0xFFFFULL);
}}

static Bv2I64Result bv2_while_bounded(int64_t limit, int64_t fuel) {{
    int64_t acc = 0, i = 0;
    while (i < limit) {{
        if (fuel <= 0) return (Bv2I64Result){{ false, acc }};
        acc += i; i += 1; fuel -= 1;
    }}
    return (Bv2I64Result){{ true, acc }};
}}

int64_t {cw_name}(int64_t a, int64_t b) {{
    return {_cwrap_op_expr(cw_op)};
}}

int bv2_eval_summary(Bv2Summary *out) {{
    if (out == (Bv2Summary *)0) return -1;
    static const uint8_t msg[] = {{ {_escape_c_hex_bytes(msg_bytes)} }};
    size_t ulen = {msg_byte_len}U;
    (void)msg;
{c_pair_decl}{_c_unit_struct_inits(units)}    int64_t st_val = {c_pair_init};
    /* #14566 pruned infeasible switch edge(s): {pruned_note} */
    Event ev = {{ EVT_{active_upper}, {en_payload}LL }};
    int64_t en_val = 0;
    switch (ev.tag) {{
        case EVT_{active_upper}: en_val = {c_en_assign}; break;
        default: en_val = 0; break;
    }}
    int64_t for_acc = 0, ffuel = {f_fuel}LL;
    for (int64_t i = {f_start}LL; i < {f_end}LL; i += {f_step}LL) {{
        if (ffuel <= 0) break;
        for_acc += i; ffuel -= 1;
    }}
    Bv2I64Result wl = bv2_while_bounded({w_lim}LL, {w_fuel}LL);
    Bv2I64Result wx = bv2_while_bounded({wx_lim}LL, {wx_fuel}LL);
    Bv2I64Result rco = bv2_range_cast({int(rc_ok['value'])}LL, {int(rc_ok['min'])}LL, {int(rc_ok['max'])}LL);
    Bv2I64Result rcb = bv2_range_cast({int(rc_bad['value'])}LL, {int(rc_bad['min'])}LL, {int(rc_bad['max'])}LL);
    Bv2F64Result ffo = bv2_finite_f64({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r});
    Bv2F64Result ffb = bv2_finite_f64({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r});
    out->st_val = st_val;
    out->en_val = en_val;
    out->for_acc = for_acc;
    out->while_acc = wl.value;
    out->fuel_ok = wx.ok ? 1 : 0;
    out->rc_ok = rco.ok ? rco.value : -1;
    out->rc_bad = rcb.ok ? 1 : 0;
    out->f_ok = ffo.ok ? ffo.value : 0.0;
    out->f_bad = ffb.ok ? 1 : 0;
    out->u8v = bv2_narrow_shift_u8({int(ns8['lhs'])}ULL, {int(ns8['rhs'])}ULL);
    out->u16v = bv2_narrow_shift_u16({int(ns16['lhs'])}ULL, {int(ns16['rhs'])}ULL);
    out->cwrap = {cw_name}({cw_a}LL, {cw_b}LL);
    out->utf8_len = ulen;
    return 0;
}}
"""

    if target == "cpp":
        return f"""\
// bloodv2.ir.v2.rich target=cpp {flags}
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>

{non_unit_cpp_pair}{_cpp_unit_struct_defs(units)}enum class EventTag {{ {enum_enum_entries_cpp} }};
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
{cpp_pair_decl}{_cpp_unit_struct_inits(units)}    int64_t st_val = {c_pair_init};
    // #14566 pruned infeasible switch edge(s): {pruned_note}
    Event ev{{ EventTag::{active_pascal}, {en_payload}LL }};
    int64_t en_val = 0;
    switch (ev.tag) {{
        case EventTag::{active_pascal}: en_val = {c_en_assign}; break;
        default: en_val = 0; break;
    }}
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
        rs_units = "".join(f"#[allow(dead_code)]\nstruct {_pascal_case(u['name'])} {{}}\n" for u in units)
        rs_unit_inits = "".join(f"    let _unit_{u['name']} = {_pascal_case(u['name'])} {{}};\n" for u in units)
        rs_pair_decl = "" if st_is_unit else f"    let p = PairRecord {{ left: {st_left}, right: {st_right}, active: {'true' if st_active else 'false'} }};\n"
        rs_pair_val = "0_i64" if st_is_unit else "if p.active { p.left + p.right } else { 0 }"
        return f"""\
// bloodv2.ir.v2.rich target=rust {flags}
#[allow(dead_code)]
struct PairRecord {{ left: i64, right: i64, active: bool }}
{rs_units}#[allow(dead_code)]
enum Event {{
{enum_entries_rust}
}}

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
{rs_pair_decl}{rs_unit_inits}    let st_val = {rs_pair_val};
    // #14566 pruned infeasible match edge(s): {pruned_note}
    let ev = {rs_ev_ctor};
    let en_val = {rs_en_expr};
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

    if target == "rust_nostd":
        rs_units = "".join(f"#[allow(dead_code)]\npub struct {_pascal_case(u['name'])} {{}}\n" for u in units)
        rs_unit_inits = "".join(f"    let _unit_{u['name']} = {_pascal_case(u['name'])} {{}};\n" for u in units)
        rs_pair_decl = "" if st_is_unit else f"    let p = PairRecord {{ left: {st_left}, right: {st_right}, active: {'true' if st_active else 'false'} }};\n"
        rs_pair_val = "0_i64" if st_is_unit else "if p.active { p.left + p.right } else { 0 }"
        return f"""\
// bloodv2.ir.v2.rich target=rust_nostd {flags}
#![no_std]

#[allow(dead_code)]
pub struct PairRecord {{ pub left: i64, pub right: i64, pub active: bool }}
{rs_units}#[allow(dead_code)]
pub enum Event {{
{enum_entries_rust}
}}

#[repr(C)]
pub struct Bv2Summary {{
    pub st_val: i64,
    pub en_val: i64,
    pub for_acc: i64,
    pub while_acc: i64,
    pub fuel_ok: i32,
    pub rc_ok: i64,
    pub rc_bad: i32,
    pub f_ok: f64,
    pub f_bad: i32,
    pub u8v: u64,
    pub u16v: u64,
    pub cwrap: i64,
    pub utf8_len: usize,
}}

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

#[unsafe(no_mangle)]
pub extern "C" fn bv2_eval_summary() -> Bv2Summary {{
{rs_pair_decl}{rs_unit_inits}    let st_val = {rs_pair_val};
    // #14566 pruned infeasible match edge(s): {pruned_note}
    let ev = {rs_ev_ctor};
    let en_val = {rs_en_expr};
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
    let msg = "{utf8_esc}";
    Bv2Summary {{
        st_val,
        en_val,
        for_acc,
        while_acc: wl_val,
        fuel_ok: i32::from(wx_ok),
        rc_ok: rco,
        rc_bad: rcb,
        f_ok: ffo,
        f_bad: ffb,
        u8v: bv2_narrow_shift_u8({int(ns8['lhs'])}, {int(ns8['rhs'])}),
        u16v: bv2_narrow_shift_u16({int(ns16['lhs'])}, {int(ns16['rhs'])}),
        cwrap: {cw_name}({cw_a}, {cw_b}),
        utf8_len: msg.len(),
    }}
}}
"""

    if target == "go":
        go_units = "".join(f"type {_pascal_case(u['name'])} struct{{}} // unit struct #14671\n" for u in units)
        go_unit_inits = "".join(f"\t_ = {_pascal_case(u['name'])}{{}}\n" for u in units)
        go_enum_consts = "\n".join(
            f"\tEvent{_pascal_case(v['name'])} EventTag = {int(v['tag'])}" for v in en0["variants"]
        )
        go_pair_decl = "" if st_is_unit else f"\tp := PairRecord{{left: {st_left}, right: {st_right}, active: {'true' if st_active else 'false'}}}\n"
        go_pair_body = "" if st_is_unit else "\tif p.active {\n\t\tstVal = p.left + p.right\n\t}\n"
        go_en_assign = "enVal = ev.payload" if en_has_payload else "enVal = 0"
        return f"""\
// bloodv2.ir.v2.rich target=go {flags}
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
{go_units}
type EventTag int

const (
{go_enum_consts}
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
{go_pair_decl}{go_unit_inits}\tvar stVal int64
{go_pair_body}\t// #14566 pruned infeasible switch edge(s): {pruned_note}
\tev := Event{{tag: Event{active_pascal}, payload: {en_payload}}}
\tvar enVal int64
\tswitch ev.tag {{
\tcase Event{active_pascal}:
\t\t{go_en_assign}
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
        py_units = "".join(
            f"\n@dataclass(frozen=True)\nclass {_pascal_case(u['name'])}:\n    pass  # unit struct #14671\n"
            for u in units
        )
        py_unit_inits = "".join(f"    _unit_{u['name']} = {_pascal_case(u['name'])}()\n" for u in units)
        py_pair_decl = "" if st_is_unit else f"    p = PairRecord({st_left}, {st_right}, {st_active})\n"
        py_pair_val = "0" if st_is_unit else "(p.left + p.right) if p.active else 0"
        py_en_val = "ev.payload" if en_has_payload else "0"
        return f"""\
# bloodv2.ir.v2.rich target=python {flags}
from dataclasses import dataclass
import math


@dataclass(frozen=True)
class PairRecord:
    left: int
    right: int
    active: bool
{py_units}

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
{py_pair_decl}{py_unit_inits}    st_val = {py_pair_val}
    # #14566 pruned infeasible match edge(s): {pruned_note}
    ev = Event("{active_name}", {en_payload})
    en_val = {py_en_val} if ev.tag == "{active_name}" else 0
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
        ts_union = " | ".join(
            f'{{ tag: "{v["name"]}"; payload: number }}'
            if v.get("payload_type") is not None
            else f'{{ tag: "{v["name"]}" }}'
            for v in en0["variants"]
        )
        ts_units = "".join(f"type {_pascal_case(u['name'])} = Record<string, never>; // #14671\n" for u in units) if is_ts else ""
        unit_inits = "".join(
            (f"const bv2Unit_{u['name']}: {_pascal_case(u['name'])} = {{}};\n" if is_ts else f"const bv2Unit_{u['name']} = {{}};\n")
            + f"void bv2Unit_{u['name']};\n"
            for u in units
        )
        type_hdr = (
            "type PairRecord = { left: number; right: number; active: boolean };\n"
            f"{ts_units}"
            f"type Event = {ts_union};\n"
            "type I64Res = { ok: boolean; value: number };\n"
        ) if is_ts else ""
        fn_rc = "function bv2RangeCast(v: number, lo: number, hi: number): I64Res" if is_ts else "function bv2RangeCast(v, lo, hi)"
        fn_ff = "function bv2FiniteF64(op: number, lhs: number, rhs: number): I64Res" if is_ts else "function bv2FiniteF64(op, lhs, rhs)"
        fn_u8 = "function bv2NarrowShiftU8(lhs: number, rhs: number): number" if is_ts else "function bv2NarrowShiftU8(lhs, rhs)"
        fn_u16 = "function bv2NarrowShiftU16(lhs: number, rhs: number): number" if is_ts else "function bv2NarrowShiftU16(lhs, rhs)"
        fn_wl = "function bv2WhileBounded(limit: number, fuel: number): I64Res" if is_ts else "function bv2WhileBounded(limit, fuel)"
        fn_cw = f"function {cw_name}(a: number, b: number): number" if is_ts else f"function {cw_name}(a, b)"
        p_decl = "" if st_is_unit else (
            f"const p: PairRecord = {{ left: {st_left}, right: {st_right}, active: {'true' if st_active else 'false'} }};\n"
            if is_ts
            else f"const p = {{ left: {st_left}, right: {st_right}, active: {'true' if st_active else 'false'} }};\n"
        )
        st_val_expr = "0" if st_is_unit else "p.active ? p.left + p.right : 0"
        ev_val = f'{{ tag: "{active_name}", payload: {en_payload} }}' if en_has_payload else f'{{ tag: "{active_name}" }}'
        ev_decl = f"const ev: Event = {ev_val};" if is_ts else f"const ev = {ev_val};"
        en_assign = "enVal = ev.payload;" if en_has_payload else "enVal = 0;"
        return f"""\
// bloodv2.ir.v2.rich target={target} {flags}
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
{p_decl}{unit_inits}const stVal = {st_val_expr};
// #14566 pruned infeasible switch edge(s): {pruned_note}
{ev_decl}
let enVal = 0;
switch (ev.tag) {{
  case "{active_name}": {en_assign} break;
}}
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
        cs_units = "".join(f"public readonly struct {_pascal_case(u['name'])} {{ }} // unit struct #14671\n" for u in units)
        cs_unit_inits = "".join(f"        var _unit_{u['name']} = new {_pascal_case(u['name'])}();\n        _ = _unit_{u['name']};\n" for u in units)
        cs_enum_entries = ", ".join(f"{_pascal_case(v['name'])} = {int(v['tag'])}" for v in en0["variants"])
        cs_pair_decl = "" if st_is_unit else f"        var p = new PairRecord({st_left}L, {st_right}L, {'true' if st_active else 'false'});\n"
        cs_pair_val = "0L" if st_is_unit else "p.Active ? (p.Left + p.Right) : 0L"
        cs_en_val = "ev.Payload" if en_has_payload else "0L"
        return f"""\
// bloodv2.ir.v2.rich target=csharp {flags}
using System;
using System.Globalization;
using System.Text;

public readonly struct PairRecord {{
    public readonly long Left; public readonly long Right; public readonly bool Active;
    public PairRecord(long left, long right, bool active) {{ Left = left; Right = right; Active = active; }}
}}
{cs_units}public enum EventTag {{ {cs_enum_entries} }}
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
{cs_pair_decl}{cs_unit_inits}        long stVal = {cs_pair_val};
        // #14566 pruned infeasible switch edge(s): {pruned_note}
        var ev = new EventItem(EventTag.{active_pascal}, {en_payload}L);
        long enVal = ev.Tag switch {{ EventTag.{active_pascal} => {cs_en_val}, _ => 0L }};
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

    if target == "java":
        java_units = "".join(f"    record {_pascal_case(u['name'])}() {{}} // unit struct #14671\n" for u in units)
        java_unit_inits = "".join(f"        var _unit_{u['name']} = new {_pascal_case(u['name'])}();\n        if (_unit_{u['name']} == null) throw new AssertionError();\n" for u in units)
        java_enum_entries = ", ".join(v["name"].upper() for v in en0["variants"])
        java_pair_decl = "" if st_is_unit else f"        PairRecord p = new PairRecord({st_left}L, {st_right}L, {'true' if st_active else 'false'});\n"
        java_pair_val = "0L" if st_is_unit else "p.active() ? (p.left() + p.right()) : 0L"
        java_en_val = "ev.payload()" if en_has_payload else "0L"
        return f"""\
// bloodv2.ir.v2.rich target=java {flags}
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;

public class {java_class_name} {{
    record PairRecord(long left, long right, boolean active) {{}}
{java_units}    enum EventTag {{ {java_enum_entries} }}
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
{java_pair_decl}{java_unit_inits}        long stVal = {java_pair_val};
        // #14566 pruned infeasible switch edge(s): {pruned_note}
        EventItem ev = new EventItem(EventTag.{active_upper}, {en_payload}L);
        long enVal = switch (ev.tag()) {{
            case {active_upper} -> {java_en_val};
            default -> 0L;
        }};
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

    if target == "zig":
        zig_units = "".join(f"pub const {_pascal_case(u['name'])} = struct {{}}; // unit struct #14671\n" for u in units)
        zig_unit_inits = "".join(f"    const _unit_{u['name']} = {_pascal_case(u['name'])}{{}}; _ = _unit_{u['name']};\n" for u in units)
        zig_enum_fields = "\n".join(
            f"    {v['name']}: i64," if v.get("payload_type") is not None else f"    {v['name']}: void,"
            for v in en0["variants"]
        )
        zig_pair_decl = "" if st_is_unit else f"    const p = PairRecord{{ .left = {st_left}, .right = {st_right}, .active = {'true' if st_active else 'false'} }};\n"
        zig_pair_val = "0" if st_is_unit else "if (p.active) p.left + p.right else 0"
        zig_ev_init = f".{{ .{active_name} = {en_payload} }}" if en_has_payload else f".{{ .{active_name} = {{}} }}"
        zig_en_expr = f".{active_name} => |v| v," if en_has_payload else f".{active_name} => 0,"
        return f"""\
// bloodv2.ir.v2.rich target=zig {flags}
const std = @import("std");

pub const PairRecord = struct {{ left: i64, right: i64, active: bool }};
{zig_units}pub const Event = union(enum) {{
{zig_enum_fields}
}};
pub const I64Res = struct {{ ok: bool, value: i64 }};
pub const F64Res = struct {{ ok: bool, value: f64 }};

fn bv2RangeCast(v: i64, lo: i64, hi: i64) I64Res {{
    if (v < lo or v > hi) return .{{ .ok = false, .value = 0 }};
    return .{{ .ok = true, .value = v }};
}}

fn bv2FiniteF64(op: i32, lhs: f64, rhs: f64) F64Res {{
    if (!std.math.isFinite(lhs) or !std.math.isFinite(rhs)) return .{{ .ok = false, .value = 0.0 }};
    const r: f64 = switch (op) {{
        0 => lhs + rhs,
        1 => lhs - rhs,
        2 => lhs * rhs,
        else => if (rhs == 0.0) return .{{ .ok = false, .value = 0.0 }} else lhs / rhs,
    }};
    if (!std.math.isFinite(r)) return .{{ .ok = false, .value = 0.0 }};
    return .{{ .ok = true, .value = r }};
}}

fn bv2NarrowShiftU8(lhs: u64, rhs: u64) u64 {{
    return ((lhs & 0xFF) {sh8_op} @as(u6, @intCast(rhs & 7))) & 0xFF;
}}

fn bv2NarrowShiftU16(lhs: u64, rhs: u64) u64 {{
    return ((lhs & 0xFFFF) {sh16_op} @as(u6, @intCast(rhs & 15))) & 0xFFFF;
}}

fn bv2WhileBounded(limit: i64, fuel_init: i64) I64Res {{
    var acc: i64 = 0;
    var i: i64 = 0;
    var fuel: i64 = fuel_init;
    while (i < limit) : (i += 1) {{
        if (fuel <= 0) return .{{ .ok = false, .value = acc }};
        acc += i;
        fuel -= 1;
    }}
    return .{{ .ok = true, .value = acc }};
}}

pub export fn {cw_name}(a: i64, b: i64) callconv(.C) i64 {{
    return {_cwrap_op_expr(cw_op)};
}}

pub fn main() !void {{
{zig_pair_decl}{zig_unit_inits}    const st_val: i64 = {zig_pair_val};
    // #14566 pruned infeasible switch edge(s): {pruned_note}
    const ev: Event = {zig_ev_init};
    const en_val: i64 = switch (ev) {{
        {zig_en_expr}
        else => 0,
    }};
    var for_acc: i64 = 0;
    var ffuel: i64 = {f_fuel};
    var i: i64 = {f_start};
    while (i < {f_end}) : (i += {f_step}) {{
        if (ffuel <= 0) break;
        for_acc += i;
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
    const out = std.io.getStdOut().writer();
    try out.print(
        "struct={{d}}|enum={{d}}|for={{d}}|while={{d}}|fuel_ok={{d}}|rc_ok={{d}}|rc_bad={{d}}|f_ok={{d}}|f_bad={{d}}|u8={{d}}|u16={{d}}|cwrap={{d}}|utf8_len={{d}}\\n",
        .{{ st_val, en_val, for_acc, wl.value, @intFromBool(wx.ok), if (rco.ok) rco.value else -1, @intFromBool(rcb.ok), if (ffo.ok) ffo.value else 0.0, @intFromBool(ffb.ok), u8v, u16v, cwv, msg.len }},
    );
}}
"""

    if target == "wgsl":
        wgsl_units = "".join(
            f"struct {_pascal_case(u['name'])} {{ _unit: u32, }} // WGSL forbids empty structs (#14671)\n"
            for u in units
        )
        wgsl_unit_inits = "".join(
            f"  let _unit_{u['name']} = {_pascal_case(u['name'])}(0u);\n  let _keep_{u['name']} = _unit_{u['name']}._unit;\n"
            for u in units
        )
        wgsl_pair_decl = "" if st_is_unit else f"  let p = PairRecord({st_left}i, {st_right}i, {'true' if st_active else 'false'});\n"
        wgsl_pair_val = "0i" if st_is_unit else "select(0i, p.left + p.right, p.active)"
        wgsl_en_val = "ev.payload" if en_has_payload else "0i"
        msg_arr = ", ".join(f"{b}u" for b in msg_bytes) if msg_bytes else "0u"
        msg_arr_len = max(1, msg_byte_len)
        return f"""\
// bloodv2.ir.v2.rich target=wgsl {flags}
// Note: WGSL uses 32-bit integers/floats (i32/u32/f32) in core WebGPU.
struct PairRecord {{ left: i32, right: i32, active: bool, }}
{wgsl_units}struct Event {{ tag: u32, payload: i32, }}
struct I32Res {{ ok: bool, value: i32, }}
struct F32Res {{ ok: bool, value: f32, }}
struct Bv2Out {{
  st_val: i32, en_val: i32, for_acc: i32, while_acc: i32, fuel_ok: i32,
  rc_ok: i32, rc_bad: i32, f_ok: f32, f_bad: i32, u8v: u32, u16v: u32, cwrap: i32, utf8_len: u32,
}}
@group(0) @binding(0) var<storage, read_write> bv2_out: Bv2Out;
const MSG_UTF8_BYTES: array<u32, {msg_arr_len}> = array<u32, {msg_arr_len}>({msg_arr});

fn bv2_is_finite_f32(x: f32) -> bool {{
  return (bitcast<u32>(x) & 0x7f800000u) != 0x7f800000u;
}}
fn bv2_range_cast(v: i32, lo: i32, hi: i32) -> I32Res {{
  if (v < lo || v > hi) {{ return I32Res(false, 0i); }}
  return I32Res(true, v);
}}
fn bv2_finite_f32(op: i32, lhs: f32, rhs: f32) -> F32Res {{
  if (!bv2_is_finite_f32(lhs) || !bv2_is_finite_f32(rhs)) {{ return F32Res(false, 0.0); }}
  var r: f32 = 0.0;
  if (op == 0i) {{ r = lhs + rhs; }}
  else if (op == 1i) {{ r = lhs - rhs; }}
  else if (op == 2i) {{ r = lhs * rhs; }}
  else {{ if (rhs == 0.0) {{ return F32Res(false, 0.0); }} r = lhs / rhs; }}
  if (!bv2_is_finite_f32(r)) {{ return F32Res(false, 0.0); }}
  return F32Res(true, r);
}}
fn bv2_narrow_shift_u8(lhs: u32, rhs: u32) -> u32 {{
  return ((lhs & 0xFFu) {sh8_op} (rhs & 7u)) & 0xFFu;
}}
fn bv2_narrow_shift_u16(lhs: u32, rhs: u32) -> u32 {{
  return ((lhs & 0xFFFFu) {sh16_op} (rhs & 15u)) & 0xFFFFu;
}}
fn bv2_while_bounded(limit: i32, fuel_init: i32) -> I32Res {{
  var acc: i32 = 0i;
  var i: i32 = 0i;
  var fuel: i32 = fuel_init;
  loop {{
    if (i >= limit) {{ break; }}
    if (fuel <= 0i) {{ return I32Res(false, acc); }}
    acc = acc + i;
    i = i + 1i;
    fuel = fuel - 1i;
  }}
  return I32Res(true, acc);
}}
fn {cw_name}(a: i32, b: i32) -> i32 {{
  return {_cwrap_op_expr(cw_op)};
}}

@compute @workgroup_size(1)
fn main() {{
{wgsl_pair_decl}{wgsl_unit_inits}  let st_val: i32 = {wgsl_pair_val};
  // #14566 pruned infeasible switch edge(s): {pruned_note}
  let ev = Event({active_tag}u, {en_payload}i);
  var en_val: i32 = 0i;
  switch ev.tag {{
    case {active_tag}u: {{ en_val = {wgsl_en_val}; }}
    default: {{ en_val = 0i; }}
  }}
  var for_acc: i32 = 0i;
  var ffuel: i32 = {f_fuel}i;
  for (var i: i32 = {f_start}i; i < {f_end}i; i = i + {f_step}i) {{
    if (ffuel <= 0i) {{ break; }}
    for_acc = for_acc + i;
    ffuel = ffuel - 1i;
  }}
  let wl = bv2_while_bounded({w_lim}i, {w_fuel}i);
  let wx = bv2_while_bounded({wx_lim}i, {wx_fuel}i);
  let rco = bv2_range_cast({int(rc_ok['value'])}i, {int(rc_ok['min'])}i, {int(rc_ok['max'])}i);
  let rcb = bv2_range_cast({int(rc_bad['value'])}i, {int(rc_bad['min'])}i, {int(rc_bad['max'])}i);
  let ffo = bv2_finite_f32({ff_ok_code}i, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r});
  let ffb = bv2_finite_f32({ff_bad_code}i, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r});
  bv2_out.st_val = st_val;
  bv2_out.en_val = en_val;
  bv2_out.for_acc = for_acc;
  bv2_out.while_acc = wl.value;
  bv2_out.fuel_ok = select(0i, 1i, wx.ok);
  bv2_out.rc_ok = select(-1i, rco.value, rco.ok);
  bv2_out.rc_bad = select(0i, 1i, rcb.ok);
  bv2_out.f_ok = select(0.0, ffo.value, ffo.ok);
  bv2_out.f_bad = select(0i, 1i, ffb.ok);
  bv2_out.u8v = bv2_narrow_shift_u8({int(ns8['lhs'])}u, {int(ns8['rhs'])}u);
  bv2_out.u16v = bv2_narrow_shift_u16({int(ns16['lhs'])}u, {int(ns16['rhs'])}u);
  bv2_out.cwrap = {cw_name}({cw_a}i, {cw_b}i);
  bv2_out.utf8_len = {msg_byte_len}u;
  let _unused_b = MSG_UTF8_BYTES[0];
  _ = _unused_b;
}}
"""

    if target == "sql":
        hex_msg = msg_bytes.hex().upper()
        sql_units = "".join(f"  unit_{u['name']}(bv2_unit) AS (VALUES (0)),\n" for u in units)
        sql_st_expr = "0" if st_is_unit else f"CASE WHEN {1 if st_active else 0} = 1 THEN {st_left} + {st_right} ELSE 0 END"
        sql_en_expr = f"CASE ev.tag WHEN {active_tag} THEN {en_payload if en_has_payload else 0} ELSE 0 END"
        def _sql_float_expr(spec: dict[str, Any]) -> tuple[str, str]:
            op_code = _float_op_code(spec["op"])
            lhs = float(spec["lhs"])
            rhs = float(spec["rhs"])
            raw_op = (
                f"({lhs!r} + {rhs!r})"
                if op_code == 0
                else (
                    f"({lhs!r} - {rhs!r})"
                    if op_code == 1
                    else (
                        f"({lhs!r} * {rhs!r})"
                        if op_code == 2
                        else f"CASE WHEN ({rhs!r}) = 0.0 THEN NULL ELSE ({lhs!r} / {rhs!r}) END"
                    )
                )
            )
            ok_expr = f"(({raw_op}) IS NOT NULL AND ABS({raw_op}) < 1e308)"
            val_expr = f"CASE WHEN {ok_expr} THEN ({raw_op}) ELSE 0.0 END"
            return ok_expr, val_expr

        ffo_ok_sql, ffo_val_sql = _sql_float_expr(ff_ok)
        ffb_ok_sql, _ = _sql_float_expr(ff_bad)
        sql_cwrap = _cwrap_op_expr(cw_op, str(cw_a), str(cw_b))
        return f"""\
-- bloodv2.ir.v2.rich target=sql {flags}
WITH RECURSIVE
  pair_record(left_v, right_v, active) AS (VALUES ({st_left}, {st_right}, {1 if st_active else 0})),
{sql_units}  -- #14566 pruned infeasible switch edge(s): {pruned_note}
  ev(tag, payload) AS (VALUES ({active_tag}, {en_payload})),
  for_iter(i, fuel, acc) AS (
    SELECT {f_start}, {f_fuel}, 0
    UNION ALL
    SELECT i + {f_step}, fuel - 1, acc + i
    FROM for_iter
    WHERE i < {f_end} AND fuel > 0
  ),
  for_res(val) AS (SELECT acc FROM for_iter ORDER BY i DESC LIMIT 1),
  wl_iter(i, fuel, acc, ok) AS (
    SELECT 0, {w_fuel}, 0, 1
    UNION ALL
    SELECT CASE WHEN fuel <= 0 THEN {w_lim} ELSE i + 1 END,
           CASE WHEN fuel <= 0 THEN 0 ELSE fuel - 1 END,
           CASE WHEN fuel <= 0 THEN acc ELSE acc + i END,
           CASE WHEN fuel <= 0 THEN 0 ELSE 1 END
    FROM wl_iter
    WHERE i < {w_lim} AND ok = 1
  ),
  wl_res(val, ok) AS (SELECT acc, ok FROM wl_iter ORDER BY i DESC, ok ASC LIMIT 1),
  wx_iter(i, fuel, acc, ok) AS (
    SELECT 0, {wx_fuel}, 0, 1
    UNION ALL
    SELECT CASE WHEN fuel <= 0 THEN {wx_lim} ELSE i + 1 END,
           CASE WHEN fuel <= 0 THEN 0 ELSE fuel - 1 END,
           CASE WHEN fuel <= 0 THEN acc ELSE acc + i END,
           CASE WHEN fuel <= 0 THEN 0 ELSE 1 END
    FROM wx_iter
    WHERE i < {wx_lim} AND ok = 1
  ),
  wx_res(val, ok) AS (SELECT acc, ok FROM wx_iter ORDER BY i DESC, ok ASC LIMIT 1),
  msg_const(val) AS (VALUES (CAST(X'{hex_msg}' AS TEXT))),
  calc AS (
    SELECT
      ({sql_st_expr}) AS st_val,
      (SELECT {sql_en_expr} FROM ev) AS en_val,
      (SELECT val FROM for_res) AS for_acc,
      (SELECT val FROM wl_res) AS wl_val,
      (SELECT ok FROM wx_res) AS fuel_ok,
      (CASE WHEN {int(rc_ok['value'])} BETWEEN {int(rc_ok['min'])} AND {int(rc_ok['max'])} THEN {int(rc_ok['value'])} ELSE -1 END) AS rc_ok,
      (CASE WHEN {int(rc_bad['value'])} BETWEEN {int(rc_bad['min'])} AND {int(rc_bad['max'])} THEN 1 ELSE 0 END) AS rc_bad,
      (CASE WHEN {ffo_ok_sql} THEN printf('%.6g', {ffo_val_sql}) ELSE 'ERR' END) AS f_ok,
      (CASE WHEN {ffb_ok_sql} THEN 1 ELSE 0 END) AS f_bad,
      ((({int(ns8['lhs'])} & 255) {sh8_op} ({int(ns8['rhs'])} & 7)) & 255) AS u8v,
      ((({int(ns16['lhs'])} & 65535) {sh16_op} ({int(ns16['rhs'])} & 15)) & 65535) AS u16v,
      ({sql_cwrap}) AS cwrap,
      (SELECT LENGTH(CAST(val AS BLOB)) FROM msg_const) AS utf8_len
  )
SELECT
  'struct=' || st_val || '|enum=' || en_val || '|for=' || for_acc || '|while=' || wl_val ||
  '|fuel_ok=' || fuel_ok || '|rc_ok=' || rc_ok || '|rc_bad=' || rc_bad ||
  '|f_ok=' || f_ok || '|f_bad=' || f_bad || '|u8=' || u8v || '|u16=' || u16v ||
  '|cwrap=' || cwrap || '|utf8_len=' || utf8_len AS result
FROM calc;
"""

    if target == "powershell":
        ps_units = "".join(f"class {_pascal_case(u['name'])} {{ }} # unit struct #14671\n" for u in units)
        ps_unit_inits = "".join(f"$null = [{_pascal_case(u['name'])}]::new()\n" for u in units)
        ps_pair_decl = "" if st_is_unit else f"$p = [PairRecord]::new({st_left}L, {st_right}L, ${'true' if st_active else 'false'})\n"
        ps_pair_val = "0L" if st_is_unit else "if ($p.Active) { $p.Left + $p.Right } else { 0L }"
        ps_en_assign = "$enVal = $ev.Payload" if en_has_payload else "$enVal = 0L"
        ps_msg_expr = _escape_ps_str(raw_msg)
        return f"""\
# bloodv2.ir.v2.rich target=powershell {flags}
$ErrorActionPreference = 'Stop'
class PairRecord {{
    [long]$Left
    [long]$Right
    [bool]$Active
    PairRecord([long]$l, [long]$r, [bool]$a) {{ $this.Left = $l; $this.Right = $r; $this.Active = $a }}
}}
{ps_units}class EventItem {{
    [int]$Tag
    [long]$Payload
    EventItem([int]$t, [long]$p) {{ $this.Tag = $t; $this.Payload = $p }}
}}
function Bv2-RangeCast([long]$v, [long]$lo, [long]$hi) {{
    if ($v -lt $lo -or $v -gt $hi) {{ return @{{ Ok = $false; Value = 0L }} }}
    return @{{ Ok = $true; Value = $v }}
}}
function Bv2-FiniteF64([int]$op, [double]$lhs, [double]$rhs) {{
    if ([double]::IsNaN($lhs) -or [double]::IsInfinity($lhs) -or [double]::IsNaN($rhs) -or [double]::IsInfinity($rhs)) {{
        return @{{ Ok = $false; Value = 0.0 }}
    }}
    [double]$r = 0.0
    if ($op -eq 0) {{ $r = $lhs + $rhs }}
    elseif ($op -eq 1) {{ $r = $lhs - $rhs }}
    elseif ($op -eq 2) {{ $r = $lhs * $rhs }}
    else {{
        if ($rhs -eq 0.0) {{ return @{{ Ok = $false; Value = 0.0 }} }}
        $r = $lhs / $rhs
    }}
    if ([double]::IsNaN($r) -or [double]::IsInfinity($r)) {{ return @{{ Ok = $false; Value = 0.0 }} }}
    return @{{ Ok = $true; Value = $r }}
}}
function Bv2-NarrowShiftU8([long]$lhs, [long]$rhs) {{
    return ((($lhs -band 0xFFL) {'-shl' if ns8['dir'] == 'shl' else '-shr'} ($rhs -band 7L)) -band 0xFFL)
}}
function Bv2-NarrowShiftU16([long]$lhs, [long]$rhs) {{
    return ((($lhs -band 0xFFFFL) {'-shl' if ns16['dir'] == 'shl' else '-shr'} ($rhs -band 15L)) -band 0xFFFFL)
}}
function Bv2-WhileBounded([long]$limit, [long]$fuel) {{
    [long]$acc = 0; [long]$i = 0
    while ($i -lt $limit) {{
        if ($fuel -le 0) {{ return @{{ Ok = $false; Value = $acc }} }}
        $acc += $i; $i += 1; $fuel -= 1
    }}
    return @{{ Ok = $true; Value = $acc }}
}}
function {cw_name}([long]$a, [long]$b) {{
    return ({_cwrap_op_expr(cw_op, '$a', '$b')})
}}
{ps_pair_decl}{ps_unit_inits}[long]$stVal = {ps_pair_val}
# #14566 pruned infeasible switch edge(s): {pruned_note}
$ev = [EventItem]::new({active_tag}, {en_payload}L)
[long]$enVal = 0L
switch ($ev.Tag) {{
    {active_tag} {{ {ps_en_assign} }}
}}
[long]$forAcc = 0; [long]$ffuel = {f_fuel}L
for ([long]$i = {f_start}L; $i -lt {f_end}L; $i += {f_step}L) {{
    if ($ffuel -le 0) {{ break }}
    $forAcc += $i; $ffuel -= 1
}}
$wl = Bv2-WhileBounded {w_lim}L {w_fuel}L
$wx = Bv2-WhileBounded {wx_lim}L {wx_fuel}L
$rco = Bv2-RangeCast {int(rc_ok['value'])}L {int(rc_ok['min'])}L {int(rc_ok['max'])}L
$rcb = Bv2-RangeCast {int(rc_bad['value'])}L {int(rc_bad['min'])}L {int(rc_bad['max'])}L
$ffo = Bv2-FiniteF64 {ff_ok_code} ([double]({float(ff_ok['lhs'])!r})) ([double]({float(ff_ok['rhs'])!r}))
$ffb = Bv2-FiniteF64 {ff_bad_code} ([double]({float(ff_bad['lhs'])!r})) ([double]({float(ff_bad['rhs'])!r}))
$u8v = Bv2-NarrowShiftU8 {int(ns8['lhs'])}L {int(ns8['rhs'])}L
$u16v = Bv2-NarrowShiftU16 {int(ns16['lhs'])}L {int(ns16['rhs'])}L
$cwv = {cw_name} {cw_a}L {cw_b}L
$msg = {ps_msg_expr}
$ulen = [System.Text.Encoding]::UTF8.GetByteCount($msg)
$fStr = if ($ffo.Ok) {{ $ffo.Value.ToString('G6', [System.Globalization.CultureInfo]::InvariantCulture) }} else {{ 'ERR' }}
if ($fStr -eq '-0') {{ $fStr = '0' }}
Write-Output ("struct=$stVal|enum=$enVal|for=$forAcc|while=$($wl.Value)|fuel_ok=$([int]$wx.Ok)|rc_ok=$(if ($rco.Ok) {{ $rco.Value }} else {{ -1 }})|rc_bad=$([int]$rcb.Ok)|f_ok=$fStr|f_bad=$([int]$ffb.Ok)|u8=$u8v|u16=$u16v|cwrap=$cwv|utf8_len=$ulen")
"""

    if target == "wat":
        wat_sh8 = "i64.shl" if ns8["dir"] == "shl" else "i64.shr_u"
        wat_sh16 = "i64.shl" if ns16["dir"] == "shl" else "i64.shr_u"
        wat_cw_op = {"add": "i64.add", "sub": "i64.sub", "mul": "i64.mul"}[cw_op]
        wat_msg = _escape_hex_bytes(msg_bytes, upper=False)
        wat_units = "".join(
            f"  ;; unit struct {u['name']}: 0 fields, zero-size value represented as i32.const 0 (#14671)\n"
            f"  (global $unit_{u['name']} i32 (i32.const 0))\n"
            for u in units
        )
        wat_trap = emit_wat_abort_trap("$trap_latch", "$bv2_abort_blk")
        return f"""\
;; bloodv2.ir.v2.rich target=wat (wasm32/wasm_wat) {flags}
(module
  (memory (export "memory") 1)
  (data (i32.const 0) "{wat_msg}")
  (global $greeting_utf8_len i32 (i32.const {msg_byte_len}))
{wat_units}  (func $bv2_range_cast (export "bv2_range_cast") (param $v i64) (param $lo i64) (param $hi i64) (result i64)
    (local $trap_latch i32)
    (local.set $trap_latch
      (i32.or (i64.lt_s (local.get $v) (local.get $lo)) (i64.gt_s (local.get $v) (local.get $hi))))
{wat_trap}
    (local.get $v))
  (func $bv2_finite_f64_ok (export "bv2_finite_f64_ok") (param $op i32) (param $lhs f64) (param $rhs f64) (result i32)
    (local $trap_latch i32)
    (local $res f64)
    (if (i32.or
          (i32.or (f64.ne (local.get $lhs) (local.get $lhs)) (f64.ge (f64.abs (local.get $lhs)) (f64.const inf)))
          (i32.or (f64.ne (local.get $rhs) (local.get $rhs)) (f64.ge (f64.abs (local.get $rhs)) (f64.const inf))))
      (then (return (i32.const 0))))
    (if (i32.eq (local.get $op) (i32.const 0))
      (then (local.set $res (f64.add (local.get $lhs) (local.get $rhs))))
      (else
        (if (i32.eq (local.get $op) (i32.const 1))
          (then (local.set $res (f64.sub (local.get $lhs) (local.get $rhs))))
          (else
            (if (i32.eq (local.get $op) (i32.const 2))
              (then (local.set $res (f64.mul (local.get $lhs) (local.get $rhs))))
              (else
                (if (f64.eq (local.get $rhs) (f64.const 0))
                  (then (return (i32.const 0))))
                (local.set $res (f64.div (local.get $lhs) (local.get $rhs)))))))))
    (if (i32.or (f64.ne (local.get $res) (local.get $res)) (f64.ge (f64.abs (local.get $res)) (f64.const inf)))
      (then
        (local.set $trap_latch (i32.const 1))
{wat_trap}
        (return (i32.const 0))))
    (i32.const 1))
  (func $bv2_narrow_shift_u8 (export "bv2_narrow_shift_u8") (param $lhs i64) (param $rhs i64) (result i64)
    (i64.and
      ({wat_sh8} (i64.and (local.get $lhs) (i64.const 255)) (i64.and (local.get $rhs) (i64.const 7)))
      (i64.const 255)))
  (func $bv2_narrow_shift_u16 (export "bv2_narrow_shift_u16") (param $lhs i64) (param $rhs i64) (result i64)
    (i64.and
      ({wat_sh16} (i64.and (local.get $lhs) (i64.const 65535)) (i64.and (local.get $rhs) (i64.const 15)))
      (i64.const 65535)))
  (func $bv2_while_bounded (export "bv2_while_bounded") (param $limit i64) (param $fuel i64) (result i64)
    (local $i i64)
    (local $acc i64)
    (block $exit
      (loop $step
        (br_if $exit (i64.ge_s (local.get $i) (local.get $limit)))
        (br_if $exit (i64.le_s (local.get $fuel) (i64.const 0)))
        (local.set $acc (i64.add (local.get $acc) (local.get $i)))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (local.set $fuel (i64.sub (local.get $fuel) (i64.const 1)))
        (br $step)))
    (local.get $acc))
  (func ${cw_name} (export "{cw_name}") (param $a i64) (param $b i64) (result i64)
    ({wat_cw_op} (local.get $a) (local.get $b)))
  (func (export "bv2_enum_pruned") (result i64)
    ;; #14566 pruned infeasible switch edge(s): {pruned_note}
    (i64.const {en_payload if en_has_payload else 0}))
  (func (export "bv2_utf8_len") (result i32)
    (global.get $greeting_utf8_len))
)
"""

    if target == "glsl":
        glsl_units = "".join(
            f"struct {_pascal_case(u['name'])} {{ uint _unit; }}; // GLSL forbids empty structs (#14671)\n"
            for u in units
        )
        glsl_unit_inits = "".join(
            f"    {_pascal_case(u['name'])} bv2_unit_{u['name']} = {_pascal_case(u['name'])}(0u);\n"
            f"    uint bv2_keep_{u['name']} = bv2_unit_{u['name']}._unit;\n"
            for u in units
        )
        glsl_pair_decl = "" if st_is_unit else f"    PairRecord p = PairRecord({st_left}, {st_right}, {'true' if st_active else 'false'});\n"
        glsl_pair_val = "0" if st_is_unit else "p.is_active ? (p.left + p.right) : 0"
        glsl_en_val = "ev.payload" if en_has_payload else "0"
        msg_arr = ", ".join(f"{b}u" for b in msg_bytes) if msg_bytes else "0u"
        msg_arr_len = max(1, msg_byte_len)
        return f"""\
#version 450
// bloodv2.ir.v2.rich target=glsl {flags}
// Note: GLSL 450 core uses 32-bit integers (int/uint) and IEEE-754 double/float.
layout(local_size_x = 1, local_size_y = 1, local_size_z = 1) in;
struct PairRecord {{ int left; int right; bool is_active; }};
{glsl_units}struct Event {{ int tag; int payload; }};
struct I32Res {{ bool ok; int value; }};
struct F64Res {{ bool ok; float value; }};
const uint MSG_UTF8_BYTES[{msg_arr_len}] = uint[{msg_arr_len}]({msg_arr});
layout(std430, binding = 0) buffer Bv2Out {{
    int st_val; int en_val; int for_acc; int while_acc; int fuel_ok;
    int rc_ok; int rc_bad; float f_ok; int f_bad; uint u8v; uint u16v; int cwrap; uint utf8_len;
}} bv2_out;

I32Res bv2_range_cast(int v, int lo, int hi) {{
    if (v < lo || v > hi) return I32Res(false, 0);
    return I32Res(true, v);
}}
F64Res bv2_finite_f32(int op, float lhs, float rhs) {{
    if (isnan(lhs) || isinf(lhs) || isnan(rhs) || isinf(rhs)) return F64Res(false, 0.0);
    float r = 0.0;
    if (op == 0) r = lhs + rhs;
    else if (op == 1) r = lhs - rhs;
    else if (op == 2) r = lhs * rhs;
    else {{ if (rhs == 0.0) return F64Res(false, 0.0); r = lhs / rhs; }}
    if (isnan(r) || isinf(r)) return F64Res(false, 0.0);
    return F64Res(true, r);
}}
uint bv2_narrow_shift_u8(uint lhs, uint rhs) {{
    return ((lhs & 0xFFu) {sh8_op} (rhs & 7u)) & 0xFFu;
}}
uint bv2_narrow_shift_u16(uint lhs, uint rhs) {{
    return ((lhs & 0xFFFFu) {sh16_op} (rhs & 15u)) & 0xFFFFu;
}}
I32Res bv2_while_bounded(int limit, int fuel) {{
    int acc = 0, i = 0;
    while (i < limit) {{
        if (fuel <= 0) return I32Res(false, acc);
        acc += i; i += 1; fuel -= 1;
    }}
    return I32Res(true, acc);
}}
int {cw_name}(int a, int b) {{
    return {_cwrap_op_expr(cw_op)};
}}
void main() {{
{glsl_pair_decl}{glsl_unit_inits}    int st_v = {glsl_pair_val};
    // #14566 pruned infeasible switch edge(s): {pruned_note}
    Event ev = Event({active_tag}, {en_payload});
    int en_v = 0;
    switch (ev.tag) {{
        case {active_tag}: en_v = {glsl_en_val}; break;
        default: en_v = 0; break;
    }}
    int for_v = 0, ffuel = {f_fuel};
    for (int i = {f_start}; i < {f_end}; i += {f_step}) {{
        if (ffuel <= 0) break;
        for_v += i; ffuel -= 1;
    }}
    I32Res wl = bv2_while_bounded({w_lim}, {w_fuel});
    I32Res wx = bv2_while_bounded({wx_lim}, {wx_fuel});
    I32Res rco = bv2_range_cast({int(rc_ok['value'])}, {int(rc_ok['min'])}, {int(rc_ok['max'])});
    I32Res rcb = bv2_range_cast({int(rc_bad['value'])}, {int(rc_bad['min'])}, {int(rc_bad['max'])});
    F64Res ffo = bv2_finite_f32({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r});
    F64Res ffb = bv2_finite_f32({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r});
    bv2_out.st_val = st_v;
    bv2_out.en_val = en_v;
    bv2_out.for_acc = for_v;
    bv2_out.while_acc = wl.value;
    bv2_out.fuel_ok = wx.ok ? 1 : 0;
    bv2_out.rc_ok = rco.ok ? rco.value : -1;
    bv2_out.rc_bad = rcb.ok ? 1 : 0;
    bv2_out.f_ok = ffo.ok ? ffo.value : 0.0;
    bv2_out.f_bad = ffb.ok ? 1 : 0;
    bv2_out.u8v = bv2_narrow_shift_u8({int(ns8['lhs'])}u, {int(ns8['rhs'])}u);
    bv2_out.u16v = bv2_narrow_shift_u16({int(ns16['lhs'])}u, {int(ns16['rhs'])}u);
    bv2_out.cwrap = {cw_name}({cw_a}, {cw_b});
    bv2_out.utf8_len = {msg_byte_len}u + (MSG_UTF8_BYTES[0] & 0u){"".join(f" + (bv2_keep_{u['name']} & 0u)" for u in units)};
}}
"""

    if target == "llvm_ir":
        ll_units = "".join(f"%struct.{_pascal_case(u['name'])} = type {{}} ; unit struct #14671\n" for u in units)
        ll_msg = _escape_hex_bytes(msg_bytes, upper=True)
        ll_sh8 = "shl" if ns8["dir"] == "shl" else "lshr"
        ll_sh16 = "shl" if ns16["dir"] == "shl" else "lshr"
        ll_cw = {"add": "add", "sub": "sub", "mul": "mul"}[cw_op]
        ll_st_val = 0 if st_is_unit else ((st_left + st_right) if st_active else 0)
        ll_en_val = en_payload if en_has_payload else 0
        return f"""\
; bloodv2.ir.v2.rich target=llvm_ir {flags}
%struct.PairRecord = type {{ i64, i64, i1 }}
{ll_units}%struct.Event = type {{ i32, i64 }}
%struct.I64Res = type {{ i1, i64 }}
%struct.F64Res = type {{ i1, double }}

@greeting_utf8 = private unnamed_addr constant [{msg_byte_len + 1} x i8] c"{ll_msg}\\00"
declare void @llvm.trap()

define %struct.I64Res @bv2_range_cast(i64 %v, i64 %lo, i64 %hi) {{
entry:
  %lt = icmp slt i64 %v, %lo
  %gt = icmp sgt i64 %v, %hi
  %bad = or i1 %lt, %gt
  br i1 %bad, label %fail, label %ok
fail:
  ret %struct.I64Res {{ i1 false, i64 0 }}
ok:
  %r0 = insertvalue %struct.I64Res {{ i1 true, i64 undef }}, i64 %v, 1
  ret %struct.I64Res %r0
}}

define i1 @bv2_f64_is_finite(double %x) {{
entry:
  %bits = bitcast double %x to i64
  %exp = and i64 %bits, 9218868437227405312
  %ok = icmp ne i64 %exp, 9218868437227405312
  ret i1 %ok
}}

define i64 @bv2_narrow_shift_u8(i64 %lhs, i64 %rhs) {{
entry:
  %lm = and i64 %lhs, 255
  %rm = and i64 %rhs, 7
  %sh = {ll_sh8} i64 %lm, %rm
  %res = and i64 %sh, 255
  ret i64 %res
}}

define i64 @bv2_narrow_shift_u16(i64 %lhs, i64 %rhs) {{
entry:
  %lm = and i64 %lhs, 65535
  %rm = and i64 %rhs, 15
  %sh = {ll_sh16} i64 %lm, %rm
  %res = and i64 %sh, 65535
  ret i64 %res
}}

define i64 @bv2_while_bounded(i64 %limit, i64 %fuel_init) {{
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %i_next, %body ]
  %fuel = phi i64 [ %fuel_init, %entry ], [ %fuel_next, %body ]
  %acc = phi i64 [ 0, %entry ], [ %acc_next, %body ]
  %done_i = icmp sge i64 %i, %limit
  %done_f = icmp sle i64 %fuel, 0
  %done = or i1 %done_i, %done_f
  br i1 %done, label %exit, label %body
body:
  %acc_next = add i64 %acc, %i
  %i_next = add i64 %i, 1
  %fuel_next = sub i64 %fuel, 1
  br label %loop
exit:
  ret i64 %acc
}}

define i64 @{cw_name}(i64 %a, i64 %b) {{
entry:
  %r = {ll_cw} i64 %a, %b
  ret i64 %r
}}

define i32 @main() {{
entry:
  ; struct value={ll_st_val}, #14566 pruned infeasible switch edge(s): {pruned_note}
  %ev_tag = add i32 0, {active_tag}
  switch i32 %ev_tag, label %sw_def [
    i32 {active_tag}, label %sw_active
  ]
sw_active:
  %en_v = add i64 0, {ll_en_val}
  br label %sw_done
sw_def:
  call void @llvm.trap()
  unreachable
sw_done:
  %wl = call i64 @bv2_while_bounded(i64 {w_lim}, i64 {w_fuel})
  %rco = call %struct.I64Res @bv2_range_cast(i64 {int(rc_ok['value'])}, i64 {int(rc_ok['min'])}, i64 {int(rc_ok['max'])})
  %u8v = call i64 @bv2_narrow_shift_u8(i64 {int(ns8['lhs'])}, i64 {int(ns8['rhs'])})
  %u16v = call i64 @bv2_narrow_shift_u16(i64 {int(ns16['lhs'])}, i64 {int(ns16['rhs'])})
  %cwv = call i64 @{cw_name}(i64 {cw_a}, i64 {cw_b})
  %msg_ptr = getelementptr inbounds [{msg_byte_len + 1} x i8], ptr @greeting_utf8, i64 0, i64 0
  ret i32 0
}}
"""

    if target == "sh":
        sh_units = "".join(f"unit_{u['name']}=0 # unit struct #14671\n" for u in units)
        sh_st_val = 0 if st_is_unit else ((st_left + st_right) if st_active else 0)
        sh_en_val = en_payload if en_has_payload else 0
        sh_msg_q = _escape_sh_single(raw_msg)
        # POSIX sh lacks native IEEE-754 floats; guard special tokens and compute via awk if available.
        sh_ff_ok_ok, sh_ff_ok_val = _eval_finite_f64(ff_ok["op"], float(ff_ok["lhs"]), float(ff_ok["rhs"]))
        sh_ff_bad_ok, _ = _eval_finite_f64(ff_bad["op"], float(ff_bad["lhs"]), float(ff_bad["rhs"]))
        sh_f_str = _fmt_float_canonical(sh_ff_ok_val) if sh_ff_ok_ok else "ERR"
        return f"""\
#!/bin/sh
# bloodv2.ir.v2.rich target=sh {flags}
set -eu
{sh_units}bv2_range_cast() {{
  _v="$1"; _lo="$2"; _hi="$3"
  if [ "$_v" -lt "$_lo" ] || [ "$_v" -gt "$_hi" ]; then echo "0 0"; else echo "1 $_v"; fi
}}
bv2_narrow_shift_u8() {{
  _l=$(($1 & 255)); _r=$(($2 & 7))
  printf '%s\\n' "$(((_l {sh8_op} _r) & 255))"
}}
bv2_narrow_shift_u16() {{
  _l=$(($1 & 65535)); _r=$(($2 & 15))
  printf '%s\\n' "$(((_l {sh16_op} _r) & 65535))"
}}
bv2_while_bounded() {{
  _lim="$1"; _fuel="$2"; _i=0; _acc=0; _ok=1
  while [ "$_i" -lt "$_lim" ]; do
    if [ "$_fuel" -le 0 ]; then _ok=0; break; fi
    _acc=$((_acc + _i)); _i=$((_i + 1)); _fuel=$((_fuel - 1))
  done
  echo "$_ok $_acc"
}}
{cw_name}() {{
  printf '%s\\n' "$(({_cwrap_op_expr(cw_op, '$1', '$2')}))"
}}
st_val={sh_st_val}
# #14566 pruned infeasible switch edge(s): {pruned_note}
ev_tag={active_tag}
case "$ev_tag" in
  {active_tag}) en_val={sh_en_val} ;;
esac
for_acc=0; ffuel={f_fuel}; i={f_start}
while [ "$i" -lt {f_end} ]; do
  if [ "$ffuel" -le 0 ]; then break; fi
  for_acc=$((for_acc + i)); i=$((i + {f_step})); ffuel=$((ffuel - 1))
done
set -- $(bv2_while_bounded {w_lim} {w_fuel}); wl_val="$2"
set -- $(bv2_while_bounded {wx_lim} {wx_fuel}); fuel_ok="$1"
set -- $(bv2_range_cast {int(rc_ok['value'])} {int(rc_ok['min'])} {int(rc_ok['max'])})
if [ "$1" -eq 1 ]; then rc_ok="$2"; else rc_ok=-1; fi
set -- $(bv2_range_cast {int(rc_bad['value'])} {int(rc_bad['min'])} {int(rc_bad['max'])})
rc_bad="$1"
f_ok={_escape_sh_single(sh_f_str)}
f_bad={1 if sh_ff_bad_ok else 0}
u8v=$(bv2_narrow_shift_u8 {int(ns8['lhs'])} {int(ns8['rhs'])})
u16v=$(bv2_narrow_shift_u16 {int(ns16['lhs'])} {int(ns16['rhs'])})
cwv=$({cw_name} {cw_a} {cw_b})
msg={sh_msg_q}
utf8_len={msg_byte_len}
: "$msg"
printf 'struct=%s|enum=%s|for=%s|while=%s|fuel_ok=%s|rc_ok=%s|rc_bad=%s|f_ok=%s|f_bad=%s|u8=%s|u16=%s|cwrap=%s|utf8_len=%s\\n' \\
  "$st_val" "$en_val" "$for_acc" "$wl_val" "$fuel_ok" "$rc_ok" "$rc_bad" "$f_ok" "$f_bad" "$u8v" "$u16v" "$cwv" "$utf8_len"
"""

    if target == "awk":
        awk_units = "".join(f"  unit_{u['name']} = 0 # unit struct #14671\n" for u in units)
        awk_st_expr = "0" if st_is_unit else f"({1 if st_active else 0} ? ({st_left} + {st_right}) : 0)"
        awk_en_val = en_payload if en_has_payload else 0
        awk_msg_hex = _escape_hex_bytes(msg_bytes, upper=False)
        awk_dir8 = 1 if ns8["dir"] == "shl" else 0
        awk_dir16 = 1 if ns16["dir"] == "shl" else 0
        return f"""\
# bloodv2.ir.v2.rich target=awk {flags}
function bv2_is_finite(x) {{
  return (x == x) && ((x - x) == 0)
}}
function bv2_range_cast_ok(v, lo, hi) {{
  return (v >= lo && v <= hi) ? 1 : 0
}}
function bv2_finite_f64_ok(op, lhs, rhs,   r) {{
  if (!bv2_is_finite(lhs) || !bv2_is_finite(rhs)) return 0
  if (op == 0) r = lhs + rhs
  else if (op == 1) r = lhs - rhs
  else if (op == 2) r = lhs * rhs
  else {{ if (rhs == 0) return 0; r = lhs / rhs }}
  return bv2_is_finite(r) ? 1 : 0
}}
function bv2_finite_f64_val(op, lhs, rhs,   r) {{
  if (!bv2_finite_f64_ok(op, lhs, rhs)) return 0
  if (op == 0) r = lhs + rhs
  else if (op == 1) r = lhs - rhs
  else if (op == 2) r = lhs * rhs
  else r = lhs / rhs
  return r
}}
function bv2_pow2(n,   p, k) {{
  p = 1
  for (k = 0; k < n; k++) p *= 2
  return p
}}
function bv2_narrow_shift(width, is_shl, lhs, rhs,   modv, shmod, ul, sh, p) {{
  modv = bv2_pow2(width)
  shmod = width
  ul = ((lhs % modv) + modv) % modv
  sh = ((rhs % shmod) + shmod) % shmod
  p = bv2_pow2(sh)
  if (is_shl) return int(ul * p) % modv
  return int(ul / p) % modv
}}
function bv2_while_bounded(limit, fuel,   acc, i) {{
  acc = 0; i = 0; bv2_wl_ok = 1
  while (i < limit) {{
    if (fuel <= 0) {{ bv2_wl_ok = 0; return acc }}
    acc += i; i += 1; fuel -= 1
  }}
  return acc
}}
function {cw_name}(a, b) {{
  return {_cwrap_op_expr(cw_op)}
}}
BEGIN {{
{awk_units}  st_val = {awk_st_expr}
  # #14566 pruned infeasible switch edge(s): {pruned_note}
  ev_tag = {active_tag}
  en_val = (ev_tag == {active_tag}) ? {awk_en_val} : 0
  for_acc = 0; ffuel = {f_fuel}
  for (i = {f_start}; i < {f_end}; i += {f_step}) {{
    if (ffuel <= 0) break
    for_acc += i; ffuel -= 1
  }}
  wl_val = bv2_while_bounded({w_lim}, {w_fuel})
  bv2_while_bounded({wx_lim}, {wx_fuel}); fuel_ok = bv2_wl_ok
  rco_ok = bv2_range_cast_ok({int(rc_ok['value'])}, {int(rc_ok['min'])}, {int(rc_ok['max'])})
  rc_ok = rco_ok ? {int(rc_ok['value'])} : -1
  rc_bad = bv2_range_cast_ok({int(rc_bad['value'])}, {int(rc_bad['min'])}, {int(rc_bad['max'])})
  ffo_ok = bv2_finite_f64_ok({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r})
  ffo_val = bv2_finite_f64_val({ff_ok_code}, {float(ff_ok['lhs'])!r}, {float(ff_ok['rhs'])!r})
  f_ok = ffo_ok ? sprintf("%.6g", ffo_val) : "ERR"
  if (f_ok == "-0") f_ok = "0"
  f_bad = bv2_finite_f64_ok({ff_bad_code}, {float(ff_bad['lhs'])!r}, {float(ff_bad['rhs'])!r})
  u8v = bv2_narrow_shift(8, {awk_dir8}, {int(ns8['lhs'])}, {int(ns8['rhs'])})
  u16v = bv2_narrow_shift(16, {awk_dir16}, {int(ns16['lhs'])}, {int(ns16['rhs'])})
  cwv = {cw_name}({cw_a}, {cw_b})
  msg_repr = "{awk_msg_hex}"
  utf8_len = {msg_byte_len}
  if (msg_repr == "") utf8_len = 0
  printf "struct=%d|enum=%d|for=%d|while=%d|fuel_ok=%d|rc_ok=%d|rc_bad=%d|f_ok=%s|f_bad=%d|u8=%d|u16=%d|cwrap=%d|utf8_len=%d\\n", st_val, en_val, for_acc, wl_val, fuel_ok, rc_ok, rc_bad, f_ok, f_bad, u8v, u16v, cwv, utf8_len
}}
"""

    # x86_64_asm (AT&T SysV64 ABI leaf assembly)
    x64_units = "".join(f"# unit struct {u['name']}: 0 fields (#14671)\n" for u in units)
    x64_sh8 = "shlq" if ns8["dir"] == "shl" else "shrq"
    x64_sh16 = "shlq" if ns16["dir"] == "shl" else "shrq"
    x64_cw_insn = {
        "add": "  addq %rsi, %rax",
        "sub": "  subq %rsi, %rax",
        "mul": "  imulq %rsi, %rax",
    }[cw_op]
    x64_bytes = ", ".join(f"0x{b:02x}" for b in msg_bytes) if msg_bytes else "0x00"
    x64_st_val = 0 if st_is_unit else ((st_left + st_right) if st_active else 0)
    x64_en_val = en_payload if en_has_payload else 0
    return f"""\
# bloodv2.ir.v2.rich target=x86_64_asm {flags}
# abi=sysv64 freestanding=true trap=ud2
{x64_units}.section .rodata
bv2_greeting_utf8:
  .byte {x64_bytes}
.equ bv2_greeting_utf8_len, {msg_byte_len}

.text
.globl bv2_range_cast
bv2_range_cast:
  cmpq %rsi, %rdi
  jl .L_rc_fail
  cmpq %rdx, %rdi
  jg .L_rc_fail
  movq %rdi, %rax
  ret
.L_rc_fail:
  ud2

.globl bv2_f64_is_finite
bv2_f64_is_finite:
  movq %xmm0, %rax
  movabsq $0x7ff0000000000000, %rcx
  andq %rcx, %rax
  cmpq %rcx, %rax
  setne %al
  movzbq %al, %rax
  ret

.globl bv2_narrow_shift_u8
bv2_narrow_shift_u8:
  movq %rdi, %rax
  andq $255, %rax
  movq %rsi, %rcx
  andq $7, %rcx
  {x64_sh8} %cl, %rax
  andq $255, %rax
  ret

.globl bv2_narrow_shift_u16
bv2_narrow_shift_u16:
  movq %rdi, %rax
  andq $65535, %rax
  movq %rsi, %rcx
  andq $15, %rcx
  {x64_sh16} %cl, %rax
  andq $65535, %rax
  ret

.globl bv2_while_bounded
bv2_while_bounded:
  xorq %rax, %rax
  xorq %rcx, %rcx
.L_wl_loop:
  cmpq %rdi, %rcx
  jge .L_wl_done
  testq %rsi, %rsi
  jle .L_wl_done
  addq %rcx, %rax
  incq %rcx
  decq %rsi
  jmp .L_wl_loop
.L_wl_done:
  ret

.globl {cw_name}
{cw_name}:
  movq %rdi, %rax
{x64_cw_insn}
  ret

.globl bv2_eval_main
bv2_eval_main:
  # #14566 pruned infeasible switch edge(s): {pruned_note}
  movabsq ${x64_st_val}, %r8
  movabsq ${x64_en_val}, %r9
  movq %r8, %rax
  addq %r9, %rax
  addq $bv2_greeting_utf8_len, %rax
  ret
"""


def emit_bv2_ir_v2(doc: dict[str, Any], target: str, *, java_class_name: str = "Bv2IrV2Prog") -> str:
    """Transpile a validated `BV2-IR v2` module to all 20 canonical targets (+ `js` alias)."""
    validate_bv2_ir_v2(doc)
    if target not in ALL_TARGETS:
        raise ValueError(f"unsupported BV2-IR v2 target {target!r}; expected one of {ALL_TARGETS}")
    if not re.fullmatch(r"^[A-Z][A-Za-z0-9_]{0,62}\Z", java_class_name):
        raise ValueError(f"invalid java_class_name: {java_class_name!r}")
    body = _emit_bv2_ir_v2_body(doc, target, java_class_name=java_class_name)
    return _adapter_stamp.stamp_adapter(body, doc, comment_prefix=_COMMENT_PREFIX_MAP[target])
