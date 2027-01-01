#!/usr/bin/env python3
"""Wave 1 real-world corpus validation harness for Route C, BloodV2 & nexus-polycc.

Runs read-only audits + disposable-copy `.bv2 -> BV2-IR v1 -> native language`
round-trip tests across real cloned repositories in `contextGitIgnored/corpus-tests/`:
  - Never modifies pristine clones and never copies external licensed source into MIT repos.
  - Credits every upstream repo, commit SHA, license file hash, and the executing LLM agent.
  - Measures cold and warm latencies separately (Abrash rule).
  - Honestly distinguishes single-module `.bv2` round-trip validation + repo-native smoke
    checks from unimplemented full-repo transpilation (`BV2-IR v2`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import adapter_stamp  # noqa: E402
import bv2emit  # noqa: E402
import bv2parse  # noqa: E402
import foreign_extract  # noqa: E402
import workspace_setup  # noqa: E402

GUARD_BV2 = """\
module corpus_guard;
#[profile(hosted)]
fn remaining_budget(cap: i64, used: i64) -> i64 needs [] fails [] requires(used >= 0) requires(cap >= used) { cap - used }
entry remaining_budget(100, 58);
"""

SPECS: list[dict[str, Any]] = [
    {"dir": "owner-kernelpatch", "field": "OS / Kernel", "lang": "c_freestanding", "owner": "Shatoshinakamoto", "smoke": "none"},
    {"dir": "owner-ai-bootstrapper", "field": "DevOps / Automation", "lang": "powershell", "owner": "Shatoshinakamoto", "smoke": "ps_ast"},
    {"dir": "owner-ledger-sqlite", "field": "Database / Ledger", "lang": "ts", "owner": "Shatoshinakamoto", "extract": "npm", "smoke": "none"},
    {"dir": "owner-mcsmanager-react", "field": "Web / Panel UI", "lang": "ts", "owner": "Shatoshinakamoto", "extract": "npm", "smoke": "none"},
    {"dir": "owner-streampal-roku", "field": "Embedded TV / Streaming", "lang": "none", "owner": "Shatoshinakamoto", "smoke": "none"},
    {"dir": "pub-zlib", "field": "Systems / Compression", "lang": "c", "owner": "madler", "smoke": "zlib_adler32"},
    {"dir": "pub-nlohmann-json", "field": "Systems / C++ Header Lib", "lang": "cpp", "owner": "nlohmann", "smoke": "nlohmann_header"},
    {"dir": "pub-ripgrep", "field": "Systems / CLI Search", "lang": "rust", "owner": "BurntSushi", "smoke": "cargo_meta"},
    {"dir": "pub-ollama", "field": "AI / LLM Inference", "lang": "go", "owner": "ollama", "smoke": "go_list"},
    {"dir": "pub-flask", "field": "Backend / Web API", "lang": "python", "owner": "pallets", "extract": "pypi", "smoke": "py_compile"},
    {"dir": "pub-raylib", "field": "Game Dev / Graphics", "lang": "c", "owner": "raysan5", "smoke": "raylib_hdr"},
    {"dir": "pub-zod", "field": "Web / TypeScript Schema", "lang": "ts", "owner": "colinhacks", "extract": "npm", "smoke": "none"},
]

COMMENT_PREFIX = {
    "c": "//",
    "c_freestanding": "//",
    "cpp": "//",
    "rust": "//",
    "go": "//",
    "ts": "//",
    "python": "#",
    "powershell": "#",
}


def _git_field(repo: Path, args: list[str]) -> str:
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False, timeout=15)
    return p.stdout.strip() if p.returncode == 0 else "unknown"


def _license_info(repo: Path) -> dict[str, Any]:
    for cand in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE", "LICENSE.MIT", "LICENSE-MIT"):
        p = repo / cand
        if p.is_file() and not p.is_symlink():
            raw = p.read_bytes()
            text = raw[:2000].decode("utf-8", errors="ignore").lower()
            hint = "unknown"
            if "mit license" in text or "permission is hereby granted, free of charge" in text:
                hint = "MIT"
            elif "apache license" in text and "version 2.0" in text:
                hint = "Apache-2.0"
            elif "gnu general public license" in text:
                hint = "GPL (external test only — never copied into MIT repos)"
            elif "provided 'as-is'" in text or "provided \"as-is\"" in text or "zlib/libpng" in text:
                hint = "Zlib"
            elif "redistribution and use in source and binary forms" in text:
                hint = "BSD-3-Clause"
            return {"file": cand, "sha256": hashlib.sha256(raw).hexdigest(), "hint": hint}
    return {"file": None, "sha256": None, "hint": "none_found_at_root"}


def _compile_and_run_roundtrip(lang: str, ir_doc: dict[str, Any]) -> dict[str, Any]:
    if lang == "none":
        return {"status": "skipped_no_emitter_yet", "note": "BrightScript planned in BloodV2 Track F"}
    t_emit = time.perf_counter()
    emitted = bv2emit.emit(ir_doc, lang)
    stamped = adapter_stamp.stamp_adapter(emitted, ir_doc, comment_prefix=COMMENT_PREFIX[lang])
    verify = adapter_stamp.verify_adapter_stamp(stamped, ir_doc)
    emit_ms = round((time.perf_counter() - t_emit) * 1000.0, 3)

    # Positive input: cap=100, used=58 -> 42. Negative input: cap=10, used=20 -> must fail closed!
    neg_doc = json.loads(json.dumps(ir_doc))
    neg_doc["entry"] = {"function": "remaining_budget", "args": [10, 20]}
    neg_src = adapter_stamp.stamp_adapter(bv2emit.emit(neg_doc, lang), neg_doc, comment_prefix=COMMENT_PREFIX[lang])

    res: dict[str, Any] = {
        "lang": lang,
        "emit_ms": emit_ms,
        "stamp_ok": verify["ok"],
        "ir_sha256": verify["expected"],
        "snippet": "\n".join(stamped.splitlines()[:14]),
    }

    with tempfile.TemporaryDirectory(prefix=f"bv2_rt_{lang}_") as tmp:
        d = Path(tmp)
        if lang == "c":
            cc = shutil.which("clang") or shutil.which("gcc")
            if not cc:
                return {**res, "status": "skipped_no_compiler"}
            src, exe = d / "guard.c", d / "guard.exe"
            src.write_text(stamped, encoding="utf-8")
            t0 = time.perf_counter()
            c_ok = subprocess.run([cc, "-std=c2x", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            t1 = time.perf_counter()
            subprocess.run([cc, "-std=c2x", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            warm_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            r_ok = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
            src.write_text(neg_src, encoding="utf-8")
            subprocess.run([cc, "-std=c2x", str(src), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            r_neg = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
            return {**res, "compiler": Path(cc).name, "cold_ms": cold_ms, "warm_ms": warm_ms, "compile_rc": c_ok.returncode, "pos_out": r_ok.stdout.strip(), "pos_rc": r_ok.returncode, "neg_rc": r_neg.returncode, "status": "pass" if (c_ok.returncode == 0 and r_ok.stdout.strip() == "42" and r_neg.returncode != 0) else "fail"}
        if lang == "c_freestanding":
            cc = shutil.which("clang") or shutil.which("gcc")
            if not cc:
                return {**res, "status": "skipped_no_compiler"}
            src, obj = d / "kguard.c", d / "kguard.o"
            src.write_text(stamped, encoding="utf-8")
            t0 = time.perf_counter()
            c_ok = subprocess.run([cc, "-std=c17", "-ffreestanding", "-nostdlib", "-Wall", "-Wextra", "-Werror", "-c", str(src), "-o", str(obj)], capture_output=True, text=True, timeout=30, check=False)
            cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            t1 = time.perf_counter()
            subprocess.run([cc, "-std=c17", "-ffreestanding", "-nostdlib", "-Wall", "-Wextra", "-Werror", "-c", str(src), "-o", str(obj)], capture_output=True, text=True, timeout=30, check=False)
            warm_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            return {**res, "compiler": Path(cc).name, "cold_ms": cold_ms, "warm_ms": warm_ms, "compile_rc": c_ok.returncode, "obj_bytes": obj.stat().st_size if obj.is_file() else 0, "status": "pass" if c_ok.returncode == 0 else "fail"}
        if lang == "cpp":
            cxx = shutil.which("clang++") or shutil.which("g++")
            if not cxx:
                return {**res, "status": "skipped_no_compiler"}
            src, exe = d / "guard.cpp", d / "guard.exe"
            src.write_text(stamped, encoding="utf-8")
            t0 = time.perf_counter()
            c_ok = subprocess.run([cxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            t1 = time.perf_counter()
            subprocess.run([cxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            warm_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            r_ok = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
            src.write_text(neg_src, encoding="utf-8")
            subprocess.run([cxx, "-std=c++20", str(src), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            r_neg = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
            return {**res, "compiler": Path(cxx).name, "cold_ms": cold_ms, "warm_ms": warm_ms, "compile_rc": c_ok.returncode, "pos_out": r_ok.stdout.strip(), "pos_rc": r_ok.returncode, "neg_rc": r_neg.returncode, "status": "pass" if (c_ok.returncode == 0 and r_ok.stdout.strip() == "42" and r_neg.returncode != 0) else "fail"}
        if lang == "rust":
            rc = shutil.which("rustc")
            if not rc:
                return {**res, "status": "skipped_no_compiler"}
            src, exe = d / "guard.rs", d / "guard.exe"
            src.write_text(stamped, encoding="utf-8")
            t0 = time.perf_counter()
            c_ok = subprocess.run([rc, "--edition=2024", "-D", "warnings", str(src), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            t1 = time.perf_counter()
            subprocess.run([rc, "--edition=2024", "-D", "warnings", str(src), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            warm_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            r_ok = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
            src.write_text(neg_src, encoding="utf-8")
            subprocess.run([rc, "--edition=2024", str(src), "-o", str(exe)], capture_output=True, text=True, timeout=30, check=False)
            r_neg = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
            return {**res, "compiler": "rustc", "cold_ms": cold_ms, "warm_ms": warm_ms, "compile_rc": c_ok.returncode, "pos_out": r_ok.stdout.strip(), "pos_rc": r_ok.returncode, "neg_rc": r_neg.returncode, "status": "pass" if (c_ok.returncode == 0 and r_ok.stdout.strip() == "42" and r_neg.returncode != 0) else "fail"}
        if lang == "go":
            go = shutil.which("go")
            if not go:
                return {**res, "status": "skipped_no_compiler"}
            src = d / "guard.go"
            src.write_text(stamped, encoding="utf-8")
            t0 = time.perf_counter()
            r_ok = subprocess.run([go, "run", str(src)], capture_output=True, text=True, timeout=60, check=False)
            cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            t1 = time.perf_counter()
            subprocess.run([go, "run", str(src)], capture_output=True, text=True, timeout=60, check=False)
            warm_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            src.write_text(neg_src, encoding="utf-8")
            r_neg = subprocess.run([go, "run", str(src)], capture_output=True, text=True, timeout=60, check=False)
            return {**res, "compiler": "go", "cold_ms": cold_ms, "warm_ms": warm_ms, "pos_out": r_ok.stdout.strip(), "pos_rc": r_ok.returncode, "neg_rc": r_neg.returncode, "status": "pass" if (r_ok.returncode == 0 and r_ok.stdout.strip() == "42" and r_neg.returncode != 0) else "fail"}
        if lang == "ts":
            node = shutil.which("node")
            if not node:
                return {**res, "status": "skipped_no_compiler"}
            src = d / "guard.ts"
            src.write_text(stamped, encoding="utf-8")
            t0 = time.perf_counter()
            r_ok = subprocess.run([node, str(src)], capture_output=True, text=True, timeout=15, check=False)
            cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            t1 = time.perf_counter()
            subprocess.run([node, str(src)], capture_output=True, text=True, timeout=15, check=False)
            warm_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            src.write_text(neg_src, encoding="utf-8")
            r_neg = subprocess.run([node, str(src)], capture_output=True, text=True, timeout=15, check=False)
            return {**res, "compiler": "node", "cold_ms": cold_ms, "warm_ms": warm_ms, "pos_out": r_ok.stdout.strip(), "pos_rc": r_ok.returncode, "neg_rc": r_neg.returncode, "status": "pass" if (r_ok.returncode == 0 and r_ok.stdout.strip() == "42" and r_neg.returncode != 0) else "fail"}
        if lang == "python":
            py = sys.executable
            src = d / "guard.py"
            src.write_text(stamped, encoding="utf-8")
            t0 = time.perf_counter()
            r_ok = subprocess.run([py, str(src)], capture_output=True, text=True, timeout=15, check=False)
            cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            t1 = time.perf_counter()
            subprocess.run([py, str(src)], capture_output=True, text=True, timeout=15, check=False)
            warm_ms = round((time.perf_counter() - t1) * 1000.0, 2)
            src.write_text(neg_src, encoding="utf-8")
            r_neg = subprocess.run([py, str(src)], capture_output=True, text=True, timeout=15, check=False)
            return {**res, "compiler": "python", "cold_ms": cold_ms, "warm_ms": warm_ms, "pos_out": r_ok.stdout.strip(), "pos_rc": r_ok.returncode, "neg_rc": r_neg.returncode, "status": "pass" if (r_ok.returncode == 0 and r_ok.stdout.strip() == "42" and r_neg.returncode != 0) else "fail"}
        if lang == "powershell":
            ps = shutil.which("pwsh") or shutil.which("powershell")
            if not ps:
                return {**res, "status": "skipped_no_compiler"}
            src = d / "guard.ps1"
            src.write_text(stamped, encoding="utf-8")
            t0 = time.perf_counter()
            r_ok = subprocess.run([ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(src)], capture_output=True, text=True, timeout=15, check=False)
            cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            src.write_text(neg_src, encoding="utf-8")
            r_neg = subprocess.run([ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(src)], capture_output=True, text=True, timeout=15, check=False)
            return {**res, "compiler": Path(ps).name, "cold_ms": cold_ms, "pos_out": r_ok.stdout.strip(), "pos_rc": r_ok.returncode, "neg_rc": r_neg.returncode, "status": "pass" if (r_ok.returncode == 0 and r_ok.stdout.strip() == "42" and r_neg.returncode != 0) else "fail"}
    return {**res, "status": "skipped"}


def _repo_native_smoke(repo: Path, smoke: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    if smoke == "zlib_adler32":
        cc = shutil.which("clang") or shutil.which("gcc")
        target = repo / "adler32.c"
        if cc and target.is_file():
            with tempfile.TemporaryDirectory() as tmp:
                p = subprocess.run([cc, "-I", str(repo), "-c", str(target), "-o", str(Path(tmp) / "adler32.o")], capture_output=True, text=True, timeout=30, check=False)
                return {"check": "compile adler32.c", "rc": p.returncode, "ms": round((time.perf_counter() - t0) * 1000.0, 2), "status": "pass" if p.returncode == 0 else "fail"}
    elif smoke == "nlohmann_header":
        cxx = shutil.which("clang++") or shutil.which("g++")
        hdr = repo / "single_include" / "nlohmann" / "json.hpp"
        if cxx and hdr.is_file():
            with tempfile.TemporaryDirectory() as tmp:
                s = Path(tmp) / "t.cpp"
                s.write_text('#include <nlohmann/json.hpp>\nint main(){ nlohmann::json j = {{"ok", 42}}; return j["ok"] == 42 ? 0 : 1; }\n', encoding="utf-8")
                exe = Path(tmp) / "t.exe"
                p = subprocess.run([cxx, "-std=c++17", "-I", str(repo / "single_include"), str(s), "-o", str(exe)], capture_output=True, text=True, timeout=60, check=False)
                if p.returncode == 0:
                    r = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=False)
                    return {"check": "compile+run nlohmann json.hpp", "rc": r.returncode, "ms": round((time.perf_counter() - t0) * 1000.0, 2), "status": "pass" if r.returncode == 0 else "fail"}
                return {"check": "compile nlohmann json.hpp", "rc": p.returncode, "ms": round((time.perf_counter() - t0) * 1000.0, 2), "status": "fail", "stderr": p.stderr[:300]}
    elif smoke == "cargo_meta":
        cargo = shutil.which("cargo")
        if cargo and (repo / "Cargo.toml").is_file():
            p = subprocess.run([cargo, "metadata", "--no-deps", "--format-version", "1", "--manifest-path", str(repo / "Cargo.toml")], capture_output=True, text=True, timeout=30, check=False)
            return {"check": "cargo metadata --no-deps", "rc": p.returncode, "ms": round((time.perf_counter() - t0) * 1000.0, 2), "status": "pass" if p.returncode == 0 else "fail"}
    elif smoke == "go_list":
        go = shutil.which("go")
        if go and (repo / "go.mod").is_file():
            p = subprocess.run([go, "list", "-m", "all"], cwd=repo, capture_output=True, text=True, timeout=30, check=False)
            return {"check": "go list -m all (module graph)", "rc": p.returncode, "ms": round((time.perf_counter() - t0) * 1000.0, 2), "status": "pass" if p.returncode == 0 else "fail"}
    elif smoke == "py_compile":
        src_dir = repo / "src" / "flask"
        py_files = sorted(src_dir.glob("*.py"))[:12] if src_dir.is_dir() else []
        if py_files:
            p = subprocess.run([sys.executable, "-m", "py_compile", *[str(f) for f in py_files]], capture_output=True, text=True, timeout=30, check=False)
            return {"check": f"py_compile {len(py_files)} flask modules", "rc": p.returncode, "ms": round((time.perf_counter() - t0) * 1000.0, 2), "status": "pass" if p.returncode == 0 else "fail"}
    elif smoke == "raylib_hdr":
        cc = shutil.which("clang") or shutil.which("gcc")
        hdr = repo / "src" / "raylib.h"
        if cc and hdr.is_file():
            p = subprocess.run([cc, "-fsyntax-only", "-I", str(repo / "src"), str(hdr)], capture_output=True, text=True, timeout=30, check=False)
            return {"check": "fsyntax-only raylib.h", "rc": p.returncode, "ms": round((time.perf_counter() - t0) * 1000.0, 2), "status": "pass" if p.returncode == 0 else "fail"}
    elif smoke == "ps_ast":
        ps = shutil.which("pwsh") or shutil.which("powershell")
        ps1s = sorted(repo.rglob("*.ps1"))[:6]
        if ps and ps1s:
            script = " ".join(f"$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('{str(f)}',[ref]$null,[ref]$e);if($e.Count -gt 0){{exit 1}};" for f in ps1s)
            p = subprocess.run([ps, "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=30, check=False)
            return {"check": f"PS AST parse {len(ps1s)} .ps1 files", "rc": p.returncode, "ms": round((time.perf_counter() - t0) * 1000.0, 2), "status": "pass" if p.returncode == 0 else "fail"}
    return {"check": "none", "status": "skipped"}


def run_wave1(corpus_dir: Path, out_md: Path | None = None) -> dict[str, Any]:
    ir_doc = bv2parse.parse_bv2(GUARD_BV2)
    bv2emit.validate_ir(ir_doc)
    records: list[dict[str, Any]] = []

    for spec in SPECS:
        rdir = corpus_dir / spec["dir"]
        if not rdir.is_dir():
            records.append({**spec, "status": "missing_clone"})
            continue
        t_ws = time.perf_counter()
        ws = workspace_setup.detect_workspace(rdir, target_os="windows")
        ws_ms = round((time.perf_counter() - t_ws) * 1000.0, 2)
        rec: dict[str, Any] = {
            "dir": spec["dir"],
            "field": spec["field"],
            "owner": spec["owner"],
            "origin": _git_field(rdir, ["remote", "get-url", "origin"]),
            "commit": _git_field(rdir, ["rev-parse", "--short=12", "HEAD"]),
            "license": _license_info(rdir),
            "workspace_setup_ms": ws_ms,
            "ecosystems": ws["ecosystems"],
            "configs_found": ws["configs_found"][:8],
            "opaque_cache_triggers": ws["opaque_cache_triggers"],
            "roundtrip": _compile_and_run_roundtrip(spec["lang"], ir_doc),
            "repo_smoke": _repo_native_smoke(rdir, spec["smoke"]),
        }
        if spec.get("extract"):
            target_dir = rdir / ("src" if (rdir / "src").is_dir() else ".")
            if spec["extract"] == "pypi" and (rdir / "src" / "flask").is_dir():
                target_dir = rdir / "src" / "flask"
            t_ex = time.perf_counter()
            try:
                ext = foreign_extract.extract_foreign_surface_static(spec["extract"], spec["dir"], "head", target_dir)
                rec["foreign_extract"] = {
                    "ms": round((time.perf_counter() - t_ex) * 1000.0, 2),
                    "tier": ext["extraction_tier"],
                    "trust": ext["trust_tier"],
                    "symbols": len(ext["symbols"]),
                    "poison_warnings": ext["prompt_injection_warnings"],
                }
            except Exception as exc:
                rec["foreign_extract"] = {"error": str(exc)[:160]}
        records.append(rec)

    summary = {
        "schema": "bloodv2.corpus-wave1.v1",
        "llm_agent_credit": "Antigravity (Google DeepMind) — Gemini session executing Route C Wave 1 harness",
        "scope_disclosure": "Tests real cloned repos (metadata, workspace_setup, foreign_extract, repo-native smoke checks) plus an added original `.bv2 -> BV2-IR v1 -> native language` round-trip guard module. Does NOT claim full-repo automatic transpilation of external repos (awaits BV2-IR v2 / BV2-ENT-09).",
        "total_repos": len(records),
        "roundtrip_passed": sum(1 for r in records if r.get("roundtrip", {}).get("status") == "pass"),
        "smoke_passed": sum(1 for r in records if r.get("repo_smoke", {}).get("status") == "pass"),
        "records": records,
    }
    if out_md is not None:
        lines = [
            "# Route C Wave 1 Real-World Corpus Test Summary",
            "",
            f"- **LLM Agent Credit:** {summary['llm_agent_credit']}",
            f"- **Repos Tested:** `{summary['total_repos']}` (`roundtrip_passed={summary['roundtrip_passed']}`, `smoke_passed={summary['smoke_passed']}`)",
            f"- **Scope Disclosure:** {summary['scope_disclosure']}",
            "",
            "## Results Matrix",
            "",
            "| Repo | Field | Origin Commit | License Hint | Scan ms | Opaque Triggers | `.bv2` Round-Trip | Cold / Warm ms | Repo-Native Smoke |",
            "|---|---|---|---|---:|---|---|---|---|",
        ]
        for r in records:
            rt = r.get("roundtrip", {})
            sm = r.get("repo_smoke", {})
            cw = f"{rt.get('cold_ms', '-')}/{rt.get('warm_ms', '-')}" if rt.get("cold_ms") is not None else "-"
            lines.append(
                f"| `{r['dir']}` | {r['field']} | `{r.get('commit', '?')}` | {r.get('license', {}).get('hint', '?')} | {r.get('workspace_setup_ms', '-')} | {', '.join(r.get('opaque_cache_triggers', [])) or 'none'} | **{rt.get('status', '?')}** (`{rt.get('lang', '-')}`) | {cw} | {sm.get('status', '-')} ({sm.get('check', '-')}) |"
            )
        lines += [
            "",
            "## Source `.bv2` Module Used for Round-Trip Checks (Original Test Helper)",
            "",
            "```text",
            GUARD_BV2.strip(),
            "```",
            "",
            "## Sample Emitted Native Snippet (`c`)",
            "",
            "```c",
            next((r["roundtrip"]["snippet"] for r in records if r.get("roundtrip", {}).get("lang") == "c" and r["roundtrip"].get("snippet")), "// none"),
            "```",
            "",
            "## Credits & External References",
            "",
            "External repositories cloned read-only (shallow `--depth 1`) strictly into git-ignored `contextGitIgnored/corpus-tests/`. No external source code was copied into MIT-licensed `BloodV2` or `nexus-polycc`.",
            "",
        ]
        for r in records:
            lines.append(f"- `{r['dir']}`: {r.get('origin', '?')} @ `{r.get('commit', '?')}` (license file: `{r.get('license', {}).get('file')}`, hint: `{r.get('license', {}).get('hint')}`)")
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run Wave 1 real-world corpus tests")
    ap.add_argument("corpus_dir", type=Path)
    ap.add_argument("--summary-md", type=Path, default=None)
    args = ap.parse_args(argv)
    print(json.dumps(run_wave1(args.corpus_dir, args.summary_md), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
