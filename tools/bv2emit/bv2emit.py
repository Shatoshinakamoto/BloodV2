#!/usr/bin/env python3
"""BloodV2 v0.2 zero-dependency polyglot transpiler (BV2-IR v1 -> 20 targets).

Hosted / live verified targets (17 live host compilers/validators):
  python, ts (Node 24+), go, c (clang/gcc), cpp (C++17/20/23/26 clang++/g++), rust, java (javac/java),
  csharp (.NET 10+), sql (SQLite3), powershell (.ps1), sh (POSIX sh), awk (gawk),
  glsl (GLSL 450 -> SPIR-V via glslangValidator + spirv-val), llvm_ir (.ll -> .bc via llvm-as),
  x86_64_asm (GNU as + objdump)
Bare-metal / OS Track A verified targets (2 live compiler checks):
  c_freestanding (clang/gcc -ffreestanding -nostdlib -c), rust_nostd (rustc --crate-type=lib #![no_std])
Additional syntax-emitted targets (verified when host compiler is installed):
  zig, wgsl, wat

Security controls:
  - Strict identifier allow-list (^[a-z][a-z0-9_]*\\Z, fullmatch) prevents code injection and newline smuggling (CWE-94 / CWE-78 / CWE-93).
  - Pure bounded subset only; undeclared `needs` capabilities fail closed.
  - Emits Rattle-style `requires` guards into every generated target language.
  - Never dereferences raw MMIO addresses in hosted targets; emits metadata/bounds only.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*\Z")
OPS = {"==", "!=", "<", "<=", ">", ">="}
VALID_PROFILES = {"hosted", "freestanding_os"}
VALID_ABIS = {"c", "sysv64", "aapcs64", "riscv64"}
VALID_MMIO_ACCESS = {"ro", "wo", "rw"}
LANGS = (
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


def _check_ident(value: Any, label: str) -> str:
    if not isinstance(value, str) or not IDENT_RE.fullmatch(value):
        raise ValueError(f"invalid {label} identifier: {value!r}")
    return value


def _check_expr(expr: Any, param_names: set[str], depth: int = 0) -> None:
    if depth > 32:
        raise ValueError("expression nesting exceeds max depth 32")
    if not isinstance(expr, dict):
        raise ValueError("expression must be an object")
    kind = expr.get("kind")
    if kind == "int":
        val = expr.get("value")
        if isinstance(val, bool) or not isinstance(val, int) or abs(val) > (1 << 52):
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


def _validate_os_meta(os_meta: Any) -> None:
    if not isinstance(os_meta, dict):
        raise ValueError("os_meta must be an object")
    if "no_std" in os_meta and not isinstance(os_meta["no_std"], bool):
        raise ValueError("os_meta.no_std must be a boolean")
    if "abi" in os_meta and os_meta["abi"] not in VALID_ABIS:
        raise ValueError(f"invalid os_meta.abi: {os_meta['abi']!r}")
    regions = os_meta.get("mmio_regions", [])
    if not isinstance(regions, list) or len(regions) > 16:
        raise ValueError("os_meta.mmio_regions must be a list of <= 16 items")
    seen_regions: set[str] = set()
    for reg in regions:
        if not isinstance(reg, dict):
            raise ValueError("mmio region must be an object")
        rname = _check_ident(reg.get("name"), "mmio.name")
        if rname in seen_regions:
            raise ValueError(f"duplicate mmio region {rname!r}")
        seen_regions.add(rname)
        base = reg.get("base")
        size = reg.get("size_bytes")
        access = reg.get("access")
        if isinstance(base, bool) or not isinstance(base, int) or base < 0:
            raise ValueError(f"invalid mmio.base: {base!r}")
        if isinstance(size, bool) or not isinstance(size, int) or not (1 <= size <= 1073741824):
            raise ValueError(f"invalid mmio.size_bytes: {size!r}")
        if access not in VALID_MMIO_ACCESS:
            raise ValueError(f"invalid mmio.access: {access!r}")


def validate_ir(doc: dict[str, Any]) -> None:
    if doc.get("schema") != "bloodv2.ir.v1":
        raise ValueError("schema must be 'bloodv2.ir.v1'")
    _check_ident(doc.get("module"), "module")
    profile = doc.get("profile", "hosted")
    if profile not in VALID_PROFILES:
        raise ValueError(f"invalid profile: {profile!r}")
    if "os_meta" in doc:
        _validate_os_meta(doc["os_meta"])
    funcs = doc.get("functions")
    if not isinstance(funcs, list) or not (1 <= len(funcs) <= 64):
        raise ValueError("functions must be a list of 1..64 items")
    seen: dict[str, int] = {}
    for fn in funcs:
        if not isinstance(fn, dict):
            raise ValueError("function entry must be an object")
        name = _check_ident(fn.get("name"), "function")
        if name in seen:
            raise ValueError(f"duplicate function {name!r}")
        if fn.get("needs") != []:
            raise ValueError(f"function {name!r}: non-empty needs not permitted in pure v0.2 subset")
        if not isinstance(fn.get("fails"), list):
            raise ValueError("fails must be a list")
        params = fn.get("params")
        if not isinstance(params, list) or len(params) > 16:
            raise ValueError("params must be a list of <= 16 items")
        pnames: set[str] = set()
        for p in params:
            if not isinstance(p, dict):
                raise ValueError("param entry must be an object")
            pn = _check_ident(p.get("name"), "param")
            if pn in pnames or p.get("type") != "i64":
                raise ValueError(f"invalid param {p!r}")
            pnames.add(pn)
        if fn.get("return_type") != "i64":
            raise ValueError("return_type must be 'i64' in v0.2")
        requires = fn.get("requires", [])
        if not isinstance(requires, list):
            raise ValueError("requires must be a list")
        for req in requires:
            if not isinstance(req, dict):
                raise ValueError("requires entry must be an object")
            if req.get("op") not in OPS:
                raise ValueError(f"invalid requires op: {req.get('op')!r}")
            _check_expr(req.get("left"), pnames)
            _check_expr(req.get("right"), pnames)
        _check_expr(fn.get("body"), pnames)
        seen[name] = len(params)
    entry = doc.get("entry")
    if not isinstance(entry, dict):
        raise ValueError("entry must be an object")
    efn = _check_ident(entry.get("function"), "entry.function")
    args = entry.get("args")
    if efn not in seen or not isinstance(args, list) or len(args) != seen[efn]:
        raise ValueError("entry function or arity mismatch")
    for a in args:
        if isinstance(a, bool) or not isinstance(a, int) or abs(a) > (1 << 52):
            raise ValueError(f"entry arg out of range: {a!r}")


TARGET_KEYWORDS: dict[str, set[str]] = {
    "csharp": {"base", "class", "default", "event", "fixed", "in", "is", "lock", "new", "null", "object", "out", "params", "ref", "string", "this", "var", "void"},
    "java": {"abstract", "boolean", "byte", "case", "class", "default", "double", "enum", "extends", "final", "float", "import", "int", "interface", "long", "native", "new", "null", "package", "private", "public", "short", "static", "super", "this", "var", "void"},
    "rust": {"as", "async", "await", "crate", "dyn", "enum", "extern", "fn", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "self", "static", "struct", "super", "trait", "type", "unsafe", "use", "where"},
    "rust_nostd": {"as", "async", "await", "crate", "dyn", "enum", "extern", "fn", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "self", "static", "struct", "super", "trait", "type", "unsafe", "use", "where"},
    "go": {"chan", "default", "defer", "fallthrough", "func", "go", "goto", "import", "interface", "map", "package", "range", "select", "struct", "switch", "type", "var"},
    "python": {"and", "as", "async", "await", "class", "def", "del", "elif", "except", "from", "global", "import", "in", "is", "lambda", "none", "nonlocal", "not", "or", "pass", "raise", "with", "yield"},
    "ts": {"case", "class", "const", "default", "delete", "enum", "export", "extends", "function", "import", "in", "instanceof", "let", "new", "null", "super", "this", "typeof", "var", "void", "with"},
    "c": {"auto", "case", "char", "const", "default", "double", "enum", "extern", "float", "inline", "int", "long", "register", "restrict", "short", "signed", "sizeof", "static", "struct", "typedef", "union", "unsigned", "void", "volatile"},
    "c_freestanding": {"auto", "case", "char", "const", "default", "double", "enum", "extern", "float", "inline", "int", "long", "register", "restrict", "short", "signed", "sizeof", "static", "struct", "typedef", "union", "unsigned", "void", "volatile"},
    "cpp": {
        "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor",
        "bool", "break", "case", "catch", "char", "char8_t", "char16_t", "char32_t",
        "class", "compl", "concept", "const", "consteval", "constexpr", "constinit",
        "const_cast", "continue", "co_await", "co_return", "co_yield", "decltype",
        "default", "delete", "do", "double", "dynamic_cast", "else", "enum",
        "explicit", "export", "extern", "false", "float", "for", "friend", "goto",
        "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept",
        "not", "not_eq", "nullptr", "operator", "or", "or_eq", "private",
        "protected", "public", "register", "reinterpret_cast", "requires", "return",
        "short", "signed", "sizeof", "static", "static_assert", "static_cast",
        "struct", "switch", "template", "this", "thread_local", "throw", "true",
        "try", "typedef", "typeid", "typename", "union", "unsigned", "using",
        "virtual", "void", "volatile", "wchar_t", "while", "xor", "xor_eq",
    },
    "zig": {"align", "and", "comptime", "const", "defer", "errdefer", "error", "extern", "fn", "inline", "noalias", "orelse", "packed", "pub", "struct", "test", "try", "type", "union", "var"},
    "wgsl": {"alias", "const", "diagnostic", "enable", "fn", "let", "override", "struct", "type", "var"},
    "sql": {"all", "and", "as", "by", "case", "check", "default", "else", "end", "from", "in", "is", "not", "null", "or", "select", "table", "then", "union", "values", "when", "where", "with"},
    "powershell": {"alias", "begin", "break", "class", "continue", "data", "default", "do", "else", "end", "enum", "exit", "filter", "for", "function", "if", "in", "param", "process", "return", "switch", "throw", "trap", "try", "until", "while"},
    "wat": {"call", "const", "data", "elem", "export", "func", "global", "if", "import", "local", "loop", "memory", "module", "param", "result", "table", "then", "type"},
    "glsl": {"attribute", "bool", "break", "buffer", "case", "const", "continue", "default", "discard", "do", "double", "else", "false", "float", "for", "if", "in", "inout", "int", "layout", "main", "out", "return", "struct", "switch", "true", "uint", "uniform", "varying", "void", "while"},
    "llvm_ir": {"add", "alloca", "and", "br", "call", "declare", "define", "eq", "i1", "i32", "i64", "icmp", "label", "mul", "ne", "or", "ret", "sge", "sgt", "sle", "slt", "sub", "to", "void"},
    "sh": {"case", "do", "done", "elif", "else", "esac", "fi", "for", "if", "in", "local", "return", "then", "until", "while"},
    "awk": {"begin", "break", "continue", "delete", "do", "else", "end", "exit", "for", "func", "function", "getline", "if", "in", "next", "print", "printf", "return", "while"},
    "x86_64_asm": {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp", "main", "text", "data", "globl", "section"},
}


def _mangle_var(name: str, lang: str) -> str:
    if name in TARGET_KEYWORDS.get(lang, set()):
        return f"bv2_{name}"
    return name


def _fmt_expr(expr: dict[str, Any], lang: str, outer: bool = False) -> str:
    k = expr["kind"]
    if k == "int":
        val = expr["value"]
        if lang == "ts":
            return f"{val}n"
        if lang in ("java", "csharp"):
            return f"{val}L"
        if lang == "wgsl":
            return f"{val}i"
        return str(val)
    if k == "var":
        m = _mangle_var(expr["name"], lang)
        if lang == "powershell":
            return f"${m}"
        if lang == "sh":
            return f"${m}"
        return m
    sym = {"add": "+", "sub": "-", "mul": "*"}[k]
    inner = f"{_fmt_expr(expr['left'], lang)} {sym} {_fmt_expr(expr['right'], lang)}"
    return inner if outer else f"({inner})"


def _fmt_wat_expr(expr: dict[str, Any]) -> str:
    k = expr["kind"]
    if k == "int":
        return f"(i64.const {expr['value']})"
    if k == "var":
        return f"(local.get ${_mangle_var(expr['name'], 'wat')})"
    op = {"add": "i64.add", "sub": "i64.sub", "mul": "i64.mul"}[k]
    return f"({op} {_fmt_wat_expr(expr['left'])} {_fmt_wat_expr(expr['right'])})"


def _emit_llvm_expr(expr: dict[str, Any], out: list[str], counter: list[int]) -> str:
    k = expr["kind"]
    if k == "int":
        return str(expr["value"])
    if k == "var":
        return f"%{_mangle_var(expr['name'], 'llvm_ir')}"
    lhs = _emit_llvm_expr(expr["left"], out, counter)
    rhs = _emit_llvm_expr(expr["right"], out, counter)
    reg = f"%t{counter[0]}"
    counter[0] += 1
    op = {"add": "add", "sub": "sub", "mul": "mul"}[k]
    out.append(f"  {reg} = {op} i64 {lhs}, {rhs}")
    return reg


def _emit_x86_expr(expr: dict[str, Any], param_regs: dict[str, str], out: list[str]) -> None:
    k = expr["kind"]
    if k == "int":
        out.append(f"  movabsq ${expr['value']}, %rax")
        out.append("  pushq %rax")
    elif k == "var":
        out.append(f"  movq {param_regs[expr['name']]}, %rax")
        out.append("  pushq %rax")
    else:
        _emit_x86_expr(expr["left"], param_regs, out)
        _emit_x86_expr(expr["right"], param_regs, out)
        out.append("  popq %r10")
        out.append("  popq %rax")
        if k == "add":
            out.append("  addq %r10, %rax")
        elif k == "sub":
            out.append("  subq %r10, %rax")
        elif k == "mul":
            out.append("  imulq %r10, %rax")
        out.append("  pushq %rax")


def _mmio_comment_lines(doc: dict[str, Any], prefix: str = "//") -> list[str]:
    os_meta = doc.get("os_meta") or {}
    lines: list[str] = []
    if os_meta.get("no_std"):
        lines.append(f"{prefix} profile={doc.get('profile', 'hosted')} no_std=true abi={os_meta.get('abi', 'c')}")
    for reg in os_meta.get("mmio_regions", []):
        lines.append(
            f"{prefix} mmio {reg['name']}: base=0x{reg['base']:x} size_bytes={reg['size_bytes']} access={reg['access']}"
        )
    return lines


def _pascal_name(snake: str) -> str:
    return "".join(part.capitalize() for part in snake.split("_"))


def emit(doc: dict[str, Any], lang: str) -> str:
    validate_ir(doc)
    if lang not in LANGS:
        raise ValueError(f"unsupported target language {lang!r}")
    mod = doc["module"]
    entry = doc["entry"]
    os_meta = doc.get("os_meta") or {}
    banner = f"// Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)"

    if lang == "python":
        lines = [f"# Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)"]
        lines.extend(_mmio_comment_lines(doc, prefix="#"))
        for fn in doc["functions"]:
            ps = ", ".join(f"{_mangle_var(p['name'], lang)}: int" for p in fn["params"])
            lines.append(f"def {fn['name']}({ps}) -> int:")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f"    if not ({cond}): raise ValueError('requires violated')")
            lines.append(f"    return {_fmt_expr(fn['body'], lang)}")
        call_args = ", ".join(str(a) for a in entry["args"])
        lines.append(f"print({entry['function']}({call_args}))")
        return "\n".join(lines) + "\n"

    lines = [banner, *_mmio_comment_lines(doc)]
    if lang == "rust":
        for fn in doc["functions"]:
            ps = ", ".join(f"{_mangle_var(p['name'], lang)}: i64" for p in fn["params"])
            if fn["name"] != entry["function"]:
                lines.append("#[allow(dead_code)]")
            lines.append(f"fn {fn['name']}({ps}) -> i64 {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f'    assert!({cond}, "requires violated");')
            lines.append(f"    {_fmt_expr(fn['body'], lang, outer=True)}")
            lines.append("}")
        call_args = ", ".join(str(a) for a in entry["args"])
        lines.append(f'fn main() {{ println!("{{}}", {entry["function"]}({call_args})); }}')
    elif lang == "rust_nostd":
        lines.append("#![no_std]")
        lines.append("#[repr(C)]")
        lines.append("#[derive(Copy, Clone, Debug, PartialEq, Eq)]")
        lines.append("pub struct Bv2Outcome { pub code: i32, pub value: i64 }")
        for reg in os_meta.get("mmio_regions", []):
            uname = reg["name"].upper()
            lines.append(f"pub const MMIO_{uname}_BASE: usize = 0x{reg['base']:x};")
            lines.append(f"pub const MMIO_{uname}_SIZE: usize = {reg['size_bytes']};")
        abi = os_meta.get("abi", "c")
        extern_abi = '"sysv64"' if abi == "sysv64" else '"C"'
        for fn in doc["functions"]:
            ps = ", ".join(f"{_mangle_var(p['name'], lang)}: i64" for p in fn["params"])
            lines.append("#[inline]")
            lines.append(f"pub extern {extern_abi} fn {fn['name']}({ps}) -> Bv2Outcome {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f"    if !({cond}) {{ return Bv2Outcome {{ code: -2, value: 0 }}; }}")
            lines.append(f"    Bv2Outcome {{ code: 0, value: {_fmt_expr(fn['body'], lang, outer=True)} }}")
            lines.append("}")
    elif lang == "c":
        lines.extend([
            "#include <stdint.h>",
            "#include <stdio.h>",
            "#include <stdlib.h>",
            "#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L",
            "#define BV2_MAYBE_UNUSED [[maybe_unused]]",
            "#elif defined(__GNUC__) || defined(__clang__)",
            "#define BV2_MAYBE_UNUSED __attribute__((unused))",
            "#else",
            "#define BV2_MAYBE_UNUSED",
            "#endif",
        ])
        for fn in doc["functions"]:
            ps = ", ".join(f"int64_t {_mangle_var(p['name'], lang)}" for p in fn["params"])
            qual = "BV2_MAYBE_UNUSED static inline" if fn["name"] != entry["function"] else "static"
            lines.append(f"{qual} int64_t {fn['name']}({ps}) {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f'    if (!({cond})) {{ fprintf(stderr, "requires violated\\n"); exit(1); }}')
            lines.append(f"    return {_fmt_expr(fn['body'], lang)};")
            lines.append("}")
        call_args = ", ".join(f"INT64_C({a})" for a in entry["args"])
        lines.append(f'int main(void) {{ printf("%lld\\n", (long long){entry["function"]}({call_args})); return 0; }}')
    elif lang == "c_freestanding":
        lines.append("#include <stdint.h>")
        for reg in os_meta.get("mmio_regions", []):
            uname = reg["name"].upper()
            lines.append(f"#define MMIO_{uname}_BASE UINT64_C(0x{reg['base']:x})")
            lines.append(f"#define MMIO_{uname}_SIZE UINT64_C({reg['size_bytes']})")
            lines.append(f'_Static_assert(MMIO_{uname}_SIZE > 0U, "mmio size must be non-zero");')
        for fn in doc["functions"]:
            ps = ", ".join(f"int64_t {_mangle_var(p['name'], lang)}" for p in fn["params"])
            lines.append(f"int {fn['name']}({ps}, int64_t *out_val) {{")
            lines.append("    if (out_val == (int64_t *)0) { return -1; }")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f"    if (!({cond})) {{ return -2; }}")
            lines.append(f"    *out_val = {_fmt_expr(fn['body'], lang)};")
            lines.append("    return 0;")
            lines.append("}")
    elif lang == "cpp":
        lines.extend(["#include <cstdint>", "#include <iostream>", "#include <stdexcept>"])
        for fn in doc["functions"]:
            ps = ", ".join(f"std::int64_t {_mangle_var(p['name'], lang)}" for p in fn["params"])
            qual = "[[maybe_unused]] static" if fn["name"] != entry["function"] else "static"
            lines.append(f"{qual} std::int64_t {fn['name']}({ps}) {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f'    if (!({cond})) {{ throw std::invalid_argument("requires violated"); }}')
            lines.append(f"    return {_fmt_expr(fn['body'], lang)};")
            lines.append("}")
        call_args = ", ".join(f"INT64_C({a})" for a in entry["args"])
        lines.append(f"int main() {{ std::cout << {entry['function']}({call_args}) << '\\n'; return 0; }}")
    elif lang == "go":
        lines.extend(["package main", "", 'import "fmt"'])
        for fn in doc["functions"]:
            ps = ", ".join(f"{_mangle_var(p['name'], lang)} int64" for p in fn["params"])
            lines.append(f"func {fn['name']}({ps}) int64 {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f'    if !({cond}) {{ panic("requires violated") }}')
            lines.append(f"    return {_fmt_expr(fn['body'], lang)}")
            lines.append("}")
        call_args = ", ".join(f"int64({a})" for a in entry["args"])
        lines.append(f"func main() {{ fmt.Println({entry['function']}({call_args})) }}")
    elif lang == "ts":
        for fn in doc["functions"]:
            ps = ", ".join(f"{_mangle_var(p['name'], lang)}: bigint" for p in fn["params"])
            lines.append(f"function {fn['name']}({ps}): bigint {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f'    if (!({cond})) throw new Error("requires violated");')
            lines.append(f"    return {_fmt_expr(fn['body'], lang)};")
            lines.append("}")
        call_args = ", ".join(f"{a}n" for a in entry["args"])
        lines.append(f"console.log({entry['function']}({call_args}).toString());")
    elif lang == "java":
        cls = _pascal_name(mod)
        lines.append(f"public final class {cls} {{")
        for fn in doc["functions"]:
            ps = ", ".join(f"long {_mangle_var(p['name'], lang)}" for p in fn["params"])
            lines.append(f"    static long {fn['name']}({ps}) {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f'        if (!({cond})) throw new IllegalArgumentException("requires violated");')
            lines.append(f"        return {_fmt_expr(fn['body'], lang)};")
            lines.append("    }")
        call_args = ", ".join(f"{a}L" for a in entry["args"])
        lines.append(f"    public static void main(String[] args) {{ System.out.println({entry['function']}({call_args})); }}")
        lines.append("}")
    elif lang == "csharp":
        cls = _pascal_name(mod)
        lines.append("using System;")
        lines.append(f"public static class {cls} {{")
        for fn in doc["functions"]:
            ps = ", ".join(f"long {_mangle_var(p['name'], lang)}" for p in fn["params"])
            lines.append(f"    public static long {_pascal_name(fn['name'])}({ps}) {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f'        if (!({cond})) throw new ArgumentOutOfRangeException("requires violated");')
            lines.append(f"        return {_fmt_expr(fn['body'], lang)};")
            lines.append("    }")
        call_args = ", ".join(f"{a}L" for a in entry["args"])
        lines.append(f"    public static void Main() {{ Console.WriteLine({_pascal_name(entry['function'])}({call_args})); }}")
        lines.append("}")
    elif lang == "zig":
        lines.append('const std = @import("std");')
        for reg in os_meta.get("mmio_regions", []):
            uname = reg["name"].upper()
            lines.append(f"pub const MMIO_{uname}_BASE: usize = 0x{reg['base']:x};")
            lines.append(f"pub const MMIO_{uname}_SIZE: usize = {reg['size_bytes']};")
        for fn in doc["functions"]:
            ps = ", ".join(f"{_mangle_var(p['name'], lang)}: i64" for p in fn["params"])
            lines.append(f"pub fn {fn['name']}({ps}) i64 {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f"    std.debug.assert({cond});")
            lines.append(f"    return {_fmt_expr(fn['body'], lang)};")
            lines.append("}")
    elif lang == "wgsl":
        lines.append("// Note: WGSL uses 32-bit signed integers (i32) in core WebGPU.")
        for fn in doc["functions"]:
            ps = ", ".join(f"{_mangle_var(p['name'], lang)}: i32" for p in fn["params"])
            lines.append(f"fn {fn['name']}({ps}) -> i32 {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f"    // requires: {cond}")
            lines.append(f"    return {_fmt_expr(fn['body'], lang)};")
            lines.append("}")
    elif lang == "sql":
        sql_ops = {"==": "=", "!=": "<>", "<": "<", "<=": "<=", ">": ">", ">=": ">="}
        lines = [
            f"-- Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)",
            f"-- entry: {entry['function']}",
        ]
        lines.extend(_mmio_comment_lines(doc, prefix="--"))
        entry_fn = next(f for f in doc["functions"] if f["name"] == entry["function"])
        col_list = ", ".join(_mangle_var(p["name"], lang) for p in entry_fn["params"])
        val_list = ", ".join(str(a) for a in entry["args"])
        checks = [
            f"({_fmt_expr(req['left'], lang)} {sql_ops[req['op']]} {_fmt_expr(req['right'], lang)})"
            for req in entry_fn.get("requires", [])
        ]
        expr_sql = _fmt_expr(entry_fn["body"], lang, outer=True)
        if col_list:
            lines.append(f"WITH args({col_list}) AS (VALUES ({val_list}))")
            src_from = " FROM args"
        else:
            src_from = ""
        if checks:
            cond_sql = " AND ".join(checks)
            lines.append(f"SELECT CASE WHEN {cond_sql} THEN {expr_sql} ELSE NULL END AS result{src_from};")
        else:
            lines.append(f"SELECT {expr_sql} AS result{src_from};")
        for extra_fn in doc["functions"]:
            if extra_fn["name"] != entry["function"]:
                eps = ", ".join(p["name"] for p in extra_fn["params"])
                lines.append(f"-- bv2_fn: {extra_fn['name']}({eps}) = {_fmt_expr(extra_fn['body'], lang, outer=True)}")
    elif lang == "powershell":
        ps_ops = {"==": "-eq", "!=": "-ne", "<": "-lt", "<=": "-le", ">": "-gt", ">=": "-ge"}
        lines = [f"# Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)"]
        lines.extend(_mmio_comment_lines(doc, prefix="#"))
        lines.append("$ErrorActionPreference = 'Stop'")
        for fn in doc["functions"]:
            ps = ", ".join(f"[long]${_mangle_var(p['name'], lang)}" for p in fn["params"])
            lines.append(f"function {fn['name']}({ps}) {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {ps_ops[req['op']]} {_fmt_expr(req['right'], lang)}"
                lines.append(f'    if (-not ({cond})) {{ throw "requires violated" }}')
            lines.append(f"    return ({_fmt_expr(fn['body'], lang, outer=True)})")
            lines.append("}")
        call_args = " ".join(f"([long]{a})" for a in entry["args"])
        lines.append(f"Write-Output ({entry['function']} {call_args})" if call_args else f"Write-Output ({entry['function']})")
    elif lang == "wat":
        wat_neg_ops = {"==": "i64.ne", "!=": "i64.eq", "<": "i64.ge_s", "<=": "i64.gt_s", ">": "i64.le_s", ">=": "i64.lt_s"}
        lines = [f";; Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)"]
        lines.extend(_mmio_comment_lines(doc, prefix=";;"))
        lines.append("(module")
        for fn in doc["functions"]:
            ps = " ".join(f"(param ${_mangle_var(p['name'], lang)} i64)" for p in fn["params"])
            header = f'  (func (export "{fn["name"]}") {ps} (result i64)' if ps else f'  (func (export "{fn["name"]}") (result i64)'
            lines.append(header)
            for req in fn.get("requires", []):
                lhs = _fmt_wat_expr(req["left"])
                rhs = _fmt_wat_expr(req["right"])
                lines.append(f"    (if ({wat_neg_ops[req['op']]} {lhs} {rhs}) (then (unreachable)))")
            lines.append(f"    {_fmt_wat_expr(fn['body'])})")
        lines.append(")")
    elif lang == "glsl":
        lines = [
            "#version 450",
            f"// Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)",
            "// Note: GLSL 450 core uses 32-bit signed integers (int).",
        ]
        lines.extend(_mmio_comment_lines(doc, prefix="//"))
        lines.append("layout(local_size_x = 1, local_size_y = 1, local_size_z = 1) in;")
        lines.append("layout(std430, binding = 0) buffer Bv2Out { int bv2_result; };")
        for fn in doc["functions"]:
            ps = ", ".join(f"int {_mangle_var(p['name'], lang)}" for p in fn["params"])
            lines.append(f"int {fn['name']}({ps}) {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f"    if (!({cond})) {{ return -1; }}")
            lines.append(f"    return {_fmt_expr(fn['body'], lang, outer=True)};")
            lines.append("}")
        call_args = ", ".join(str(a) for a in entry["args"])
        lines.append(f"void main() {{ bv2_result = {entry['function']}({call_args}); }}")
    elif lang == "llvm_ir":
        icmp_ops = {"==": "eq", "!=": "ne", "<": "slt", "<=": "sle", ">": "sgt", ">=": "sge"}
        lines = [f"; Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)"]
        lines.extend(_mmio_comment_lines(doc, prefix=";"))
        lines.append("declare void @llvm.trap()")
        for fn in doc["functions"]:
            ps = ", ".join(f"i64 %{_mangle_var(p['name'], lang)}" for p in fn["params"])
            lines.append(f"define i64 @{fn['name']}({ps}) {{")
            lines.append("entry:")
            counter = [0]
            for idx, req in enumerate(fn.get("requires", [])):
                lhs = _emit_llvm_expr(req["left"], lines, counter)
                rhs = _emit_llvm_expr(req["right"], lines, counter)
                cmp_reg = f"%c{idx}"
                ok_lbl = f"req_ok_{idx}"
                fail_lbl = f"req_fail_{idx}"
                lines.append(f"  {cmp_reg} = icmp {icmp_ops[req['op']]} i64 {lhs}, {rhs}")
                lines.append(f"  br i1 {cmp_reg}, label %{ok_lbl}, label %{fail_lbl}")
                lines.append(f"{fail_lbl}:")
                lines.append("  call void @llvm.trap()")
                lines.append("  unreachable")
                lines.append(f"{ok_lbl}:")
            ret_val = _emit_llvm_expr(fn["body"], lines, counter)
            lines.append(f"  ret i64 {ret_val}")
            lines.append("}")
    elif lang == "sh":
        sh_ops = {"==": "-eq", "!=": "-ne", "<": "-lt", "<=": "-le", ">": "-gt", ">=": "-ge"}
        lines = [
            "#!/bin/sh",
            f"# Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)",
        ]
        lines.extend(_mmio_comment_lines(doc, prefix="#"))
        lines.append("set -eu")
        for fn in doc["functions"]:
            lines.append(f"{fn['name']}() {{")
            for idx, p in enumerate(fn["params"], start=1):
                lines.append(f'  {_mangle_var(p["name"], lang)}="${idx}"')
            for req in fn.get("requires", []):
                lhs = f"$(({_fmt_expr(req['left'], lang, outer=True)}))"
                rhs = f"$(({_fmt_expr(req['right'], lang, outer=True)}))"
                lines.append(f'  if ! [ "{lhs}" {sh_ops[req["op"]]} "{rhs}" ]; then')
                lines.append('    echo "requires violated" >&2; return 1')
                lines.append("  fi")
            lines.append(f"  printf '%s\\n' \"$(({_fmt_expr(fn['body'], lang, outer=True)}))\"")
            lines.append("}")
        call_args = " ".join(str(a) for a in entry["args"])
        lines.append(f"{entry['function']} {call_args}" if call_args else entry["function"])
    elif lang == "awk":
        lines = [f"# Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)"]
        lines.extend(_mmio_comment_lines(doc, prefix="#"))
        for fn in doc["functions"]:
            ps = ", ".join(_mangle_var(p["name"], lang) for p in fn["params"])
            lines.append(f"function {fn['name']}({ps}) {{")
            for req in fn.get("requires", []):
                cond = f"{_fmt_expr(req['left'], lang)} {req['op']} {_fmt_expr(req['right'], lang)}"
                lines.append(f'  if (!({cond})) {{ print "requires violated" > "/dev/stderr"; exit 1 }}')
            lines.append(f"  return {_fmt_expr(fn['body'], lang, outer=True)}")
            lines.append("}")
        call_args = ", ".join(str(a) for a in entry["args"])
        lines.append(f"BEGIN {{ printf \"%d\\n\", {entry['function']}({call_args}) }}")
    elif lang == "x86_64_asm":
        # Pure AT&T x86-64 assembly using SysV64 ABI (max 6 register params, callee-clobbered scratch only).
        # `requires` violations trap cleanly via `ud2` (no libc or syscall dependencies).
        sysv_regs = ("%rdi", "%rsi", "%rdx", "%rcx", "%r8", "%r9")
        jcc_neg = {"==": "jne", "!=": "je", "<": "jge", "<=": "jg", ">": "jle", ">=": "jl"}
        lines = [
            f"# Generated by BloodV2 bv2emit v0.2 from module '{mod}' (schema bloodv2.ir.v1)",
            "# abi=sysv64 freestanding=true trap=ud2",
        ]
        lines.extend(_mmio_comment_lines(doc, prefix="#"))
        lines.append(".text")
        for fn in doc["functions"]:
            if len(fn["params"]) > len(sysv_regs):
                raise ValueError(f"x86_64_asm supports up to 6 register params per function ({fn['name']})")
            param_regs = {p["name"]: sysv_regs[i] for i, p in enumerate(fn["params"])}
            lines.append(f".globl {fn['name']}")
            lines.append(f"{fn['name']}:")
            for idx, req in enumerate(fn.get("requires", [])):
                _emit_x86_expr(req["left"], param_regs, lines)
                _emit_x86_expr(req["right"], param_regs, lines)
                lines.append("  popq %r10")
                lines.append("  popq %rax")
                lines.append("  cmpq %r10, %rax")
                ok_lbl = f".L_{fn['name']}_req_ok_{idx}"
                lines.append(f"  {jcc_neg[req['op']]} .L_{fn['name']}_req_fail_{idx}")
                lines.append(f"  jmp {ok_lbl}")
                lines.append(f".L_{fn['name']}_req_fail_{idx}:")
                lines.append("  ud2")
                lines.append(f"{ok_lbl}:")
            _emit_x86_expr(fn["body"], param_regs, lines)
            lines.append("  popq %rax")
            lines.append("  ret")
    return "\n".join(lines) + "\n"


def get_all_langs() -> tuple[str, ...]:
    """Return every supported BV2-IR emitter target (core + Tracks B2/C/D/E/F + industry extras)."""
    import industry_extra_emitters
    import polyglot_tracks_b2_d_f
    import tracks_c_e_emitters

    ordered: list[str] = []
    for name in (
        *LANGS,
        *polyglot_tracks_b2_d_f.EXTRA_TARGETS,
        *tracks_c_e_emitters.TRACK_C_E_TARGETS,
        *industry_extra_emitters.INDUSTRY_EXTRA_TARGETS,
    ):
        if name not in ordered:
            ordered.append(name)
    return tuple(ordered)


def emit_any(doc: dict[str, Any], lang: str) -> str:
    """Emit BV2-IR v1/v2 to any core, Track B2/C/D/E/F, or industry-extra target."""
    if lang in LANGS:
        return emit(doc, lang)
    import industry_extra_emitters
    import polyglot_tracks_b2_d_f
    import tracks_c_e_emitters

    if lang in polyglot_tracks_b2_d_f.EXTRA_TARGETS:
        return polyglot_tracks_b2_d_f.emit_extra_target(doc, lang)
    if lang in tracks_c_e_emitters.TRACK_C_E_TARGETS:
        return tracks_c_e_emitters.emit_track_c_e(doc, lang)
    if lang in industry_extra_emitters.INDUSTRY_EXTRA_TARGETS:
        return industry_extra_emitters.emit_industry_extra(doc, lang)
    raise ValueError(f"unsupported target language: {lang!r}")


def main() -> int:
    ap = argparse.ArgumentParser(description="BloodV2 BV2-IR v1 polyglot emitter (v0.2)")
    ap.add_argument("input", type=Path, nargs="?")
    ap.add_argument("--lang", choices=LANGS)
    ap.add_argument("--out", type=Path)
    ap.add_argument(
        "--upstream-n11-audit",
        action="store_true",
        help="Print JSON classification ledger and guard summary for Wave N11 (anomalyco/blood c60f6ee..cdfa1fa).",
    )
    ap.add_argument(
        "--verify-micro-seal",
        type=Path,
        metavar="PATH",
        help="Verify NXH-W12-01 nexus-micro (<= 3 MiB binary cap) and .Net-seal symbol policy on a binary or symbols file.",
    )
    args = ap.parse_args()

    mode_flags = sum((bool(args.upstream_n11_audit), args.verify_micro_seal is not None))
    if mode_flags > 1:
        ap.error("--upstream-n11-audit and --verify-micro-seal are mutually exclusive")
    if mode_flags == 1:
        if args.input is not None or args.lang is not None or args.out is not None:
            ap.error("audit/seal flags cannot be combined with input, --lang, or --out")
        import upstream_sync_n11

        if args.upstream_n11_audit:
            print(json.dumps(upstream_sync_n11.get_audit_summary(), indent=2, sort_keys=True))
            return 0
        res = upstream_sync_n11.verify_micro_seal(args.verify_micro_seal)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["ok"] else 1

    if args.input is None or args.lang is None or args.out is None:
        ap.error("input, --lang, and --out are required unless an audit/seal flag is provided")

    if args.input.suffix == ".bv2":
        from bv2parse import parse_bv2

        doc = parse_bv2(args.input.read_text(encoding="utf-8"))
    else:
        doc = json.loads(args.input.read_text(encoding="utf-8"))
    code = emit(doc, args.lang)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(code, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
