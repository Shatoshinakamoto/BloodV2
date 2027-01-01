#!/usr/bin/env python3
"""BloodV2 Built-in Full-Stack Debugger, Cross-Language Stack-Trace Mapper & Auto-Audit Suite.

Eliminates ad-hoc LLM test/debug script boilerplate while keeping full compatibility
with existing project test scripts (`bloodv2.auto-audit.v1`, stdlib only):
  1. `trace_ir(ir_doc, fn_name, args)`: step-by-step deterministic BV2-IR v1 evaluator
     recording full call frames, sub-expression evaluations, every `requires(...)`
     predicate result, and structured failure counterexamples (`bloodv2.stack-trace.v1`).
  2. `build_source_map(ir_doc, emitted_source, lang)`: maps emitted native lines
     (C, C++, Rust, Go, TS, Python, Java, C#, PowerShell, sh, awk) back to the exact
     `.bv2` module, function name, and `requires` guard index.
  3. `map_native_diagnostic(diag_text, source_map)`: rewrites opaque native compiler
     or runtime crash messages into structured `.bv2`-origin stack frames.
  4. `auto_audit(bv2_text, target_langs=..., run_native=...)`: automatically runs
     entry smoke, derived negative precondition boundary tests, range/overflow sweeps
     (`CWE-190` awareness), capability checks, `@generated sha256` stamp checks,
     and live native target parity checks — emitting one JSON report for LLMs.

Security controls:
  - Pure bounded evaluation (depth <= 32, zero `eval`/`exec`, CWE-94).
  - Never runs untrusted external scripts; native parity executes only validated
    `bv2emit` output inside a temporary directory with strict timeouts (CCR-6).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import adapter_stamp  # noqa: E402
import bv2emit  # noqa: E402
import bv2parse  # noqa: E402

MAX_EVAL_DEPTH = 32
I32_MAX = (1 << 31) - 1
SAFE_INT_LIMIT = 1 << 52
I64_MAX = (1 << 63) - 1
LINE_NUM_RE = re.compile(r"(?:line\s+(\d+)|:(\d+)(?::\d+)?)")
COMMENT_PREFIX = {
    "c": "//", "c_freestanding": "//", "cpp": "//", "cpp17": "//", "cpp23": "//",
    "rust": "//", "rust_nostd": "//", "go": "//", "ts": "//", "java": "//",
    "csharp": "//", "zig": "//", "wgsl": "//", "glsl": "//", "python": "#",
    "powershell": "#", "sh": "#", "awk": "#", "x86_64_asm": "#", "riscv64_asm": "#",
    "arm64_asm": "//", "sql": "--", "llvm_ir": ";", "wat": ";;",
    "ocaml": ";", "haskell": "--", "elixir": "#", "fortran90": "!",
    "cobol_comp3": "/*", "gdscript": "#", "ue5_cpp": "//",
    "blueprint_ir_u39": "json", "systemverilog": "//", "verilog": "//", "vhdl": "--",
    "pascal": "//", "ada": "--", "kotlin": "//", "scala": "//", "groovy": "//",
    "fsharp": "//", "swift": "//", "dart": "//", "objc": "//", "ruby": "#",
    "php": "//", "perl": "#", "lua": "--", "r_lang": "#", "julia": "#",
    "erlang": ";", "gleam": "//", "clojure": ";", "scheme": ";",
    "common_lisp": ";", "racket": ";", "prolog": ";", "nim": "#",
    "crystal": "#", "dlang": "//", "odin": "//", "vlang": "//", "forth": "--",
    "solidity": "//", "hlsl": "//", "openscad": "//", "brightscript": ";",
}


def _find_host_tool(*names: str) -> str | None:
    for n in names:
        if os.name == "nt" and n in ("bash", "sh"):
            for base in (r"C:\Program Files\Git\bin", r"C:\Program Files\Git\usr\bin", r"C:\msys64\usr\bin"):
                cand = Path(base) / f"{n}.exe"
                if cand.is_file():
                    return str(cand)
        hit = shutil.which(n)
        if hit:
            if os.name == "nt" and n in ("bash", "sh"):
                low = hit.lower()
                if "\\windows\\system32\\bash.exe" in low or "\\windowsapps\\bash.exe" in low:
                    continue
            return hit
        if os.name == "nt":
            for base in (r"C:\msys64\usr\bin", r"C:\msys64\mingw64\bin"):
                cand = Path(base) / (n if n.endswith(".exe") else f"{n}.exe")
                if cand.is_file():
                    return str(cand)
    return None


def _eval_expr(expr: dict[str, Any], env: dict[str, int], trace: list[dict[str, Any]], depth: int = 0) -> int:
    if depth > MAX_EVAL_DEPTH:
        raise ValueError("expression evaluation exceeded max depth 32")
    kind = expr["kind"]
    if kind == "int":
        val = int(expr["value"])
        return val
    if kind == "var":
        name = expr["name"]
        if name not in env:
            raise ValueError(f"unbound variable {name!r}")
        return env[name]
    if kind in ("add", "sub", "mul"):
        lhs = _eval_expr(expr["left"], env, trace, depth + 1)
        rhs = _eval_expr(expr["right"], env, trace, depth + 1)
        if kind == "add":
            res = lhs + rhs
        elif kind == "sub":
            res = lhs - rhs
        else:
            res = lhs * rhs
        trace.append({
            "op": kind,
            "lhs": lhs,
            "rhs": rhs,
            "result": res,
            "overflow_i32": res > I32_MAX or res < -(1 << 31),
            "overflow_i53": abs(res) > SAFE_INT_LIMIT,
            "overflow_i64": res > I64_MAX or res < -(1 << 63),
        })
        return res
    raise ValueError(f"unsupported expr kind: {kind!r}")


def _cmp(op: str, lhs: int, rhs: int) -> bool:
    if op == "==":
        return lhs == rhs
    if op == "!=":
        return lhs != rhs
    if op == "<":
        return lhs < rhs
    if op == "<=":
        return lhs <= rhs
    if op == ">":
        return lhs > rhs
    if op == ">=":
        return lhs >= rhs
    raise ValueError(f"unsupported op: {op!r}")


def _fmt_expr_short(expr: dict[str, Any]) -> str:
    k = expr["kind"]
    if k == "int":
        return str(expr["value"])
    if k == "var":
        return expr["name"]
    sym = {"add": "+", "sub": "-", "mul": "*"}[k]
    return f"({_fmt_expr_short(expr['left'])} {sym} {_fmt_expr_short(expr['right'])})"


def trace_ir(ir_doc: dict[str, Any], fn_name: str | None = None, args: list[int] | None = None) -> dict[str, Any]:
    """Deterministically execute & trace a BV2-IR v1 function with full frame info."""
    bv2emit.validate_ir(ir_doc)
    entry = ir_doc.get("entry") or {}
    target_fn = fn_name or entry.get("function")
    call_args = args if args is not None else list(entry.get("args", []))
    fn = next((f for f in ir_doc["functions"] if f["name"] == target_fn), None)
    if fn is None:
        raise ValueError(f"unknown function: {target_fn!r}")
    if len(call_args) != len(fn["params"]):
        raise ValueError(f"arity mismatch for {target_fn}: expected {len(fn['params'])}, got {len(call_args)}")

    env = {p["name"]: int(v) for p, v in zip(fn["params"], call_args)}
    req_checks: list[dict[str, Any]] = []
    expr_trace: list[dict[str, Any]] = []
    overflow_warnings: list[str] = []

    for idx, req in enumerate(fn.get("requires", [])):
        lhs = _eval_expr(req["left"], env, expr_trace)
        rhs = _eval_expr(req["right"], env, expr_trace)
        ok = _cmp(req["op"], lhs, rhs)
        cond_str = f"{_fmt_expr_short(req['left'])} {req['op']} {_fmt_expr_short(req['right'])}"
        req_checks.append({"index": idx, "expr": cond_str, "lhs": lhs, "op": req["op"], "rhs": rhs, "passed": ok})
        if not ok:
            return {
                "schema": "bloodv2.stack-trace.v1",
                "status": "requires_violated",
                "module": ir_doc["module"],
                "frames": [
                    {
                        "frame": 0,
                        "module": ir_doc["module"],
                        "function": fn["name"],
                        "bv2_guard_index": idx,
                        "locals": env,
                        "failed_predicate": cond_str,
                        "evaluated": f"{lhs} {req['op']} {rhs} -> false",
                    }
                ],
                "requires_checks": req_checks,
                "expr_trace": expr_trace,
                "return_value": None,
                "hint": f"Adjust inputs so `{cond_str}` holds (current: {lhs} {req['op']} {rhs}).",
            }

    ret = _eval_expr(fn["body"], env, expr_trace)
    for step in expr_trace:
        if step["overflow_i64"]:
            overflow_warnings.append(f"i64:{step['op']}({step['lhs']}, {step['rhs']})={step['result']} exceeds signed i64 (C/C++ UB risk, CWE-190)")
        elif step["overflow_i53"]:
            overflow_warnings.append(f"i53:{step['op']}({step['lhs']}, {step['rhs']})={step['result']} exceeds safe JS i53 precision")
        elif step["overflow_i32"]:
            overflow_warnings.append(f"i32:{step['op']}({step['lhs']}, {step['rhs']})={step['result']} exceeds signed i32 (JVM/C#/GLSL wrap risk)")
    if ret > I64_MAX or ret < -(1 << 63):
        overflow_warnings.append(f"i64:return value {ret} exceeds signed i64 range (CWE-190)")
    elif abs(ret) > SAFE_INT_LIMIT:
        overflow_warnings.append(f"i53:return value {ret} exceeds safe JS i53 range (CWE-190)")
    elif ret > I32_MAX or ret < -(1 << 31):
        overflow_warnings.append(f"i32:return value {ret} exceeds signed i32 range (wrap risk)")

    return {
        "schema": "bloodv2.stack-trace.v1",
        "status": "ok",
        "module": ir_doc["module"],
        "frames": [{"frame": 0, "module": ir_doc["module"], "function": fn["name"], "locals": env}],
        "requires_checks": req_checks,
        "expr_trace": expr_trace,
        "return_value": ret,
        "overflow_warnings": overflow_warnings,
    }


def build_source_map(ir_doc: dict[str, Any], stamped_source: str, lang: str) -> dict[str, Any]:
    """Map emitted native line numbers back to `.bv2` module/function/guard metadata."""
    lines = stamped_source.splitlines()
    entries: list[dict[str, Any]] = []
    fn_names = [f["name"] for f in ir_doc["functions"]]
    cur_fn = fn_names[0] if fn_names else "unknown"
    guard_idx = 0
    for lineno, text in enumerate(lines, start=1):
        for name in fn_names:
            if re.search(rf"\b{re.escape(name)}\b", text) and any(k in text for k in ("def ", "fn ", "func ", "function ", "static ", "public ")):
                cur_fn = name
                guard_idx = 0
        kind = "code"
        idx_out: int | None = None
        if "@generated sha256:" in text:
            kind = "generated_stamp"
        elif "requires violated" in text:
            kind = "requires_guard"
            idx_out = guard_idx
            guard_idx += 1
        elif cur_fn and re.search(rf"\b{re.escape(cur_fn)}\b", text):
            kind = "function_sig_or_call"
        entries.append({"native_line": lineno, "module": ir_doc["module"], "function": cur_fn, "kind": kind, "guard_index": idx_out})
    return {
        "schema": "bloodv2.source-map.v1",
        "module": ir_doc["module"],
        "lang": lang,
        "native_lines": len(lines),
        "entries": entries,
    }


def map_native_diagnostic(diag_text: str, source_map: dict[str, Any]) -> dict[str, Any]:
    """Attach `.bv2` module/function/guard context to a native error or runtime trace."""
    by_line = {e["native_line"]: e for e in source_map.get("entries", [])}
    mapped_frames: list[dict[str, Any]] = []
    seen_lines: set[int] = set()
    for match in LINE_NUM_RE.finditer(diag_text):
        raw = match.group(1) or match.group(2)
        if not raw:
            continue
        lineno = int(raw)
        if lineno in by_line and lineno not in seen_lines:
            seen_lines.add(lineno)
            mapped_frames.append(by_line[lineno])
    if not mapped_frames and "requires violated" in diag_text.lower():
        for e in source_map.get("entries", []):
            if e["kind"] == "requires_guard":
                mapped_frames.append(e)
                break
    return {
        "lang": source_map.get("lang"),
        "module": source_map.get("module"),
        "raw_excerpt": diag_text.strip()[:400],
        "bv2_frames": mapped_frames,
    }


def _derive_boundary_cases(ir_doc: dict[str, Any]) -> list[tuple[str, list[int]]]:
    """Automatically synthesize positive, boundary, and failing counterexample inputs."""
    entry = ir_doc["entry"]
    fn = next(f for f in ir_doc["functions"] if f["name"] == entry["function"])
    arity = len(fn["params"])
    base_args = list(entry["args"])
    cases: list[tuple[str, list[int]]] = [("entry", base_args)]
    if arity > 0:
        cases.append(("all_zero", [0] * arity))
        cases.append(("negative_first", [-1] + base_args[1:]))
        cases.append(("reversed_pair", list(reversed(base_args))))
        if arity >= 2:
            cases.append(("equal_boundary", [base_args[0]] * arity))
        cases.append(("large_safe_i32", [100_000 + i for i in range(arity)]))
    return cases


def _run_native_parity(lang: str, pos_doc: dict[str, Any], neg_doc: dict[str, Any], expected_pos: int | None) -> dict[str, Any]:
    prefix = COMMENT_PREFIX[lang]
    if prefix == "/*":
        pos_src = bv2emit.emit_any(pos_doc, lang)
        neg_src = bv2emit.emit_any(neg_doc, lang)
        # COBOL fixed-format uses column-7 indicator '*' for comments.
        digest_pos = adapter_stamp.ir_canonical_sha256(pos_doc)
        digest_neg = adapter_stamp.ir_canonical_sha256(neg_doc)
        pos_src = f"      * @generated sha256:{digest_pos} — DO NOT EDIT BY HAND (BV2-ENT-19)\n" + pos_src
        neg_src = f"      * @generated sha256:{digest_neg} — DO NOT EDIT BY HAND (BV2-ENT-19)\n" + neg_src
    else:
        pos_src = adapter_stamp.stamp_adapter(bv2emit.emit_any(pos_doc, lang), pos_doc, comment_prefix=prefix)
        neg_src = adapter_stamp.stamp_adapter(bv2emit.emit_any(neg_doc, lang), neg_doc, comment_prefix=prefix)
    smap = build_source_map(pos_doc, pos_src, lang)
    stamp_ok = adapter_stamp.verify_adapter_stamp(pos_src, pos_doc)["ok"]

    exe_name = "p.exe" if os.name == "nt" else "p"
    with tempfile.TemporaryDirectory(prefix=f"bv2_aud_{lang}_") as tmp:
        d = Path(tmp)
        if lang == "python":
            f = d / "m.py"
            f.write_text(pos_src, encoding="utf-8", newline="\n")
            p_ok = subprocess.run([sys.executable, str(f)], capture_output=True, text=True, timeout=15, check=False)
            f.write_text(neg_src, encoding="utf-8", newline="\n")
            p_neg = subprocess.run([sys.executable, str(f)], capture_output=True, text=True, timeout=15, check=False)
        elif lang == "ts":
            node = shutil.which("node")
            if not node:
                return {"lang": lang, "status": "skipped_no_runtime", "stamp_ok": stamp_ok}
            f = d / "m.ts"
            f.write_text(pos_src, encoding="utf-8", newline="\n")
            p_ok = subprocess.run([node, str(f)], capture_output=True, text=True, timeout=15, check=False)
            f.write_text(neg_src, encoding="utf-8", newline="\n")
            p_neg = subprocess.run([node, str(f)], capture_output=True, text=True, timeout=15, check=False)
        elif lang == "c":
            cc = shutil.which("clang") or shutil.which("gcc")
            if not cc:
                return {"lang": lang, "status": "skipped_no_runtime", "stamp_ok": stamp_ok}
            f, exe = d / "m.c", d / exe_name
            f.write_text(pos_src, encoding="utf-8", newline="\n")
            c1 = subprocess.run([cc, "-std=c2x", "-Wall", "-Wextra", "-Werror", str(f), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            if c1.returncode != 0:
                return {"lang": lang, "status": "fail", "stamp_ok": stamp_ok, "diagnostic": map_native_diagnostic(c1.stderr, smap)}
            p_ok = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
            f.write_text(neg_src, encoding="utf-8", newline="\n")
            subprocess.run([cc, "-std=c2x", str(f), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            p_neg = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
        elif lang == "cpp":
            cxx = shutil.which("clang++") or shutil.which("g++")
            if not cxx:
                return {"lang": lang, "status": "skipped_no_runtime", "stamp_ok": stamp_ok}
            f, exe = d / "m.cpp", d / exe_name
            f.write_text(pos_src, encoding="utf-8", newline="\n")
            c1 = subprocess.run([cxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", str(f), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            if c1.returncode != 0:
                return {"lang": lang, "status": "fail", "stamp_ok": stamp_ok, "diagnostic": map_native_diagnostic(c1.stderr, smap)}
            p_ok = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
            f.write_text(neg_src, encoding="utf-8", newline="\n")
            subprocess.run([cxx, "-std=c++20", str(f), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            p_neg = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
        elif lang == "rust":
            rc = shutil.which("rustc")
            if not rc:
                return {"lang": lang, "status": "skipped_no_runtime", "stamp_ok": stamp_ok}
            f, exe = d / "m.rs", d / exe_name
            f.write_text(pos_src, encoding="utf-8", newline="\n")
            c1 = subprocess.run([rc, "--edition=2024", "-D", "warnings", str(f), "-o", str(exe)], capture_output=True, text=True, timeout=45, check=False)
            if c1.returncode != 0:
                return {"lang": lang, "status": "fail", "stamp_ok": stamp_ok, "diagnostic": map_native_diagnostic(c1.stderr, smap)}
            p_ok = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
            f.write_text(neg_src, encoding="utf-8", newline="\n")
            subprocess.run([rc, "--edition=2024", str(f), "-o", str(exe)], capture_output=True, text=True, timeout=45, check=False)
            p_neg = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
        elif lang == "go":
            go = _find_host_tool("go")
            if not go:
                return {"lang": lang, "status": "skipped_no_runtime", "stamp_ok": stamp_ok}
            f = d / "m.go"
            f.write_text(pos_src, encoding="utf-8", newline="\n")
            p_ok = subprocess.run([go, "run", str(f)], capture_output=True, text=True, timeout=60, check=False)
            f.write_text(neg_src, encoding="utf-8", newline="\n")
            p_neg = subprocess.run([go, "run", str(f)], capture_output=True, text=True, timeout=60, check=False)
        elif lang == "sh":
            sh = _find_host_tool("sh", "bash")
            if not sh:
                return {"lang": lang, "status": "skipped_no_runtime", "stamp_ok": stamp_ok}
            f = d / "m.sh"
            f.write_text(pos_src, encoding="utf-8", newline="\n")
            p_ok = subprocess.run([sh, str(f)], capture_output=True, text=True, timeout=15, check=False)
            f.write_text(neg_src, encoding="utf-8", newline="\n")
            p_neg = subprocess.run([sh, str(f)], capture_output=True, text=True, timeout=15, check=False)
        elif lang == "awk":
            awk = _find_host_tool("gawk", "awk")
            if not awk:
                return {"lang": lang, "status": "skipped_no_runtime", "stamp_ok": stamp_ok}
            f = d / "m.awk"
            f.write_text(pos_src, encoding="utf-8", newline="\n")
            p_ok = subprocess.run([awk, "-f", str(f)], input="", capture_output=True, text=True, timeout=15, check=False)
            f.write_text(neg_src, encoding="utf-8", newline="\n")
            p_neg = subprocess.run([awk, "-f", str(f)], input="", capture_output=True, text=True, timeout=15, check=False)
        else:
            return {"lang": lang, "status": "syntax_emitted_only", "stamp_ok": stamp_ok}

        pos_match = p_ok.returncode == 0 and (expected_pos is None or p_ok.stdout.strip() == str(expected_pos))
        neg_trapped = p_neg.returncode != 0
        return {
            "lang": lang,
            "status": "pass" if (stamp_ok and pos_match and neg_trapped) else "fail",
            "stamp_ok": stamp_ok,
            "pos_stdout": p_ok.stdout.strip(),
            "expected_pos": str(expected_pos) if expected_pos is not None else None,
            "neg_rc": p_neg.returncode,
            "neg_mapped_diag": map_native_diagnostic(p_neg.stderr or p_neg.stdout, smap) if neg_trapped else None,
        }


def auto_audit(bv2_text: str, *, target_langs: list[str] | None = None, run_native: bool = True) -> dict[str, Any]:
    """Run full pre-built LLM test, trace, boundary-sweep, security, and parity audit."""
    t0 = time.perf_counter()
    ir_doc = bv2parse.parse_bv2(bv2_text)
    bv2emit.validate_ir(ir_doc)

    # 1. Execute derived boundary & counterexample cases through BV2-IR tracer
    case_reports: list[dict[str, Any]] = []
    first_failing_args: list[int] | None = None
    entry_expected: int | None = None
    overflow_hits = 0
    for label, cargs in _derive_boundary_cases(ir_doc):
        tr = trace_ir(ir_doc, args=cargs)
        if label == "entry" and tr["status"] == "ok":
            entry_expected = tr["return_value"]
        if tr["status"] == "requires_violated" and first_failing_args is None:
            first_failing_args = cargs
        overflow_hits += len(tr.get("overflow_warnings", []))
        case_reports.append({
            "case": label,
            "args": cargs,
            "status": tr["status"],
            "return_value": tr["return_value"],
            "failed_predicate": tr["frames"][0].get("failed_predicate") if tr["status"] != "ok" else None,
        })

    # 2. Native parity & mapped crash diagnostics
    parity: list[dict[str, Any]] = []
    if run_native:
        langs = target_langs or ["python", "ts", "c"]
        if first_failing_args is None:
            first_failing_args = list(ir_doc["entry"]["args"])
        neg_doc = json.loads(json.dumps(ir_doc))
        neg_doc["entry"] = {"function": ir_doc["entry"]["function"], "args": first_failing_args}
        all_langs = bv2emit.get_all_langs()
        for lang in langs:
            if lang not in all_langs:
                raise ValueError(f"unknown target lang: {lang!r}")
            # Only require neg_trapped if we actually found a failing counterexample!
            res = _run_native_parity(lang, ir_doc, neg_doc, entry_expected)
            if first_failing_args == list(ir_doc["entry"]["args"]):
                # No failing precondition found — check stamp & pos match only.
                res["note"] = "no_requires_violation_derived"
                if res.get("stamp_ok") and res.get("pos_stdout") == str(entry_expected):
                    res["status"] = "pass"
            parity.append(res)

    security_findings: list[str] = []
    if overflow_hits > 0:
        security_findings.append(f"CWE-190_safe_i53_exceeded:{overflow_hits}")
    for fn in ir_doc["functions"]:
        if not fn.get("requires"):
            security_findings.append(f"advisory_no_requires_guard:{fn['name']}")

    all_ok = (
        entry_expected is not None
        and all(p["status"] in ("pass", "skipped_no_runtime", "syntax_emitted_only") for p in parity)
    )
    return {
        "schema": "bloodv2.auto-audit.v1",
        "module": ir_doc["module"],
        "verdict": "pass" if all_ok else "fail",
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "cases_run": len(case_reports),
        "boundary_cases": case_reports,
        "native_parity": parity,
        "security_findings": security_findings,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BloodV2 built-in debugger, stack tracer & auto-audit suite")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_tr = sub.add_parser("trace", help="Trace a .bv2 module execution with full frame & predicate diagnostics")
    p_tr.add_argument("bv2_file", type=Path)
    p_tr.add_argument("--args", default=None, help="Comma-separated integer args overriding entry")

    p_aud = sub.add_parser("audit", help="Run full automated test, boundary, security & native-parity audit")
    p_aud.add_argument("bv2_file", type=Path)
    p_aud.add_argument("--langs", default="python,ts,c")
    p_aud.add_argument("--no-native", action="store_true")

    args = ap.parse_args(argv)
    text = args.bv2_file.read_text(encoding="utf-8")
    if args.cmd == "trace":
        ir_doc = bv2parse.parse_bv2(text)
        ov = [int(x.strip()) for x in args.args.split(",") if x.strip()] if args.args else None
        out = trace_ir(ir_doc, args=ov)
        print(json.dumps(out, indent=2))
        return 0 if out["status"] == "ok" else 1
    out = auto_audit(text, target_langs=[x.strip() for x in args.langs.split(",") if x.strip()], run_native=not args.no_native)
    print(json.dumps(out, indent=2))
    return 0 if out["verdict"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
