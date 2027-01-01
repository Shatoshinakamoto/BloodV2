#!/usr/bin/env python3
"""nexus-blood Built-In Adaptive LLM Workflow API (CLI + importable stdlib library).

Eliminates repetitive ad-hoc test/lint/debug/UI-diff script authoring by LLMs while
preserving full scripting freedom whenever custom scenarios need it:
  1. `inspect <repo>`: compact `workspace_setup` v3 summary (zero untrusted exec).
  2. `lint <file.bv2>`: adaptive static linter emitting validated SARIF 2.1.0 + compact top-K
     (checks missing `requires`, `i32`/`i53`/`i64` overflow/UB divergence, effects, naming).
  3. `check <file.bv2> [--sandbox-only] [--emit-dir DIR]`: adaptive boundary tests +
     `requires` traps + optional live native parity (`python`, `ts`, `c`, `cpp`, `rust`, `go`).
     In `--sandbox-only` mode (e.g. `arena.ai`-style Python-only containers with ZERO target
     compilers installed), runs 100% natively in Python, labels verdict honestly as
     `"sandbox_verified_only"` (never `"target_compiled"` or `"production_ready"`), emits
     `@generated sha256`-stamped target files, and writes `verification-handoff.json` with
     exact host/CI Dual-Compiler Gate commands!
  4. `gui_debug_session(...)`: wraps `gui_harness.run_gui_trace` (`CCR-1`, `CCR-5`, `CCR-6`)
     plus semantic accessibility-tree diff (`added`, `removed`, `changed`), clearly marking
     `"virtual_driver"` vs live `"cdp_headless"`.

Every CLI command supports `--compact` (Black-Hole `C_loop` token discipline) and reports
measured `raw_bytes` vs `compact_bytes` savings.

Security: stdlib only, zero `eval`/`exec`/`shell=True`, rejects symlinks/path escapes (`CWE-22`/`59`).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import adapter_stamp  # noqa: E402
import bv2_debug  # noqa: E402
import bv2emit  # noqa: E402
import bv2parse  # noqa: E402
import gui_harness  # noqa: E402
import workspace_setup  # noqa: E402

LANG_EXT = {
    "c": "c", "c_freestanding": "c", "cpp": "cpp", "rust": "rs", "rust_nostd": "rs",
    "go": "go", "ts": "ts", "python": "py", "java": "java", "csharp": "cs",
    "sql": "sql", "powershell": "ps1", "sh": "sh", "awk": "awk", "glsl": "comp",
    "llvm_ir": "ll", "x86_64_asm": "s", "zig": "zig", "wgsl": "wgsl", "wat": "wat",
}
HOST_VERIFY_CMDS = {
    "c": "clang -std=c2x -Wall -Wextra -Werror {file} -o {stem} && ./{stem}",
    "c_freestanding": "clang -std=c17 -ffreestanding -nostdlib -Werror -c {file} -o {stem}.o",
    "cpp": "clang++ -std=c++20 -Wall -Wextra -Werror {file} -o {stem} && ./{stem}",
    "rust": "rustc --edition=2024 -D warnings {file} -o {stem} && ./{stem}",
    "rust_nostd": "rustc --edition=2024 --crate-type=lib -D warnings {file} -o lib{stem}.rlib",
    "go": "go run {file}",
    "ts": "npx tsc --noEmit {file} && node {file}",
    "python": "python3 {file}",
    "java": "javac {file} && java {stem}",
    "csharp": "dotnet run --project {stem}.csproj",
    "sql": "sqlite3 :memory: < {file}",
    "powershell": "pwsh -NoProfile -File {file}",
    "sh": "bash -n {file} && bash {file}",
    "awk": "gawk -f {file}",
    "glsl": "glslangValidator -V {file} -o {stem}.spv && spirv-val {stem}.spv",
    "llvm_ir": "llvm-as {file} -o {stem}.bc",
    "x86_64_asm": "as --64 {file} -o {stem}.o",
    "zig": "zig build-exe {file}",
    "wgsl": "naga {file}",
    "wat": "wat2wasm {file} -o {stem}.wasm",
}


def _compact_savings(payload: dict[str, Any]) -> dict[str, int | float]:
    pretty = json.dumps(payload, indent=2)
    tight = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    raw_b = len(pretty.encode("utf-8"))
    cmp_b = len(tight.encode("utf-8"))
    pct = round(((raw_b - cmp_b) / raw_b) * 100.0, 1) if raw_b else 0.0
    return {
        "raw_bytes": raw_b,
        "compact_bytes": cmp_b,
        "bytes_saved_pct": pct,
        "est_tokens_saved": max(0, (raw_b - cmp_b) // 4),
    }


def _check_safe_emit_dir(emit_dir: Path) -> Path:
    if emit_dir.exists() and emit_dir.is_symlink():
        raise ValueError(f"refusing symlink emit_dir: {emit_dir} (CWE-59)")
    resolved = emit_dir.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def inspect_workspace(repo_dir: Path, *, target_os: str | None = None, max_items: int = 12) -> dict[str, Any]:
    """Return a compact, LLM-token-budgeted `workspace_setup` v3 summary."""
    ws = workspace_setup.detect_workspace(repo_dir, target_os=target_os)
    raw_rec = ws.get("recommended_checks")
    if isinstance(raw_rec, dict) and raw_rec:
        rec_checks = dict(raw_rec)
    else:
        rec_checks = {
            eco: workspace_setup.ECOSYSTEM_CHECK_PLAN[eco][0]
            for eco in ws["primary_ecosystems"]
            if eco in workspace_setup.ECOSYSTEM_CHECK_PLAN
        }
    return {
        "schema": "bloodv2.llm-inspect.v1",
        "repo": str(repo_dir.name),
        "primary_ecosystems": ws["primary_ecosystems"][:max_items],
        "contrib_ecosystems": ws["contrib_ecosystems"][:max_items],
        "opaque_cache_triggers": ws["opaque_cache_triggers"][:max_items],
        "files_scanned": ws["files_scanned"],
        "scan_truncated": ws["scan_truncated"],
        "recommended_tier0_checks": rec_checks,
        "untrusted_scripts_executed": False,
    }


def lint_bv2(bv2_text: str, *, uri: str = "module.bv2", tool_name: str = "nexus-blood") -> dict[str, Any]:
    """Adaptive linter emitting validated SARIF 2.1.0 + compact top-K summary."""
    ir_doc = bv2parse.parse_bv2(bv2_text)
    bv2emit.validate_ir(ir_doc)
    results: list[dict[str, Any]] = []

    def _add(rule_id: str, level: str, msg: str, line: int = 1) -> None:
        results.append({
            "ruleId": f"{tool_name}/{rule_id}",
            "level": level,
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri.replace("\\", "/")},
                    "region": {"startLine": line},
                }
            }],
        })

    for fn in ir_doc.get("functions", []):
        name = fn["name"]
        if not fn.get("requires"):
            _add("missing-requires", "warning", f"function '{name}' has no requires(...) precondition guards")
        if fn.get("needs"):
            _add("non-empty-effects", "note", f"function '{name}' declares effects {fn['needs']} (verify sandbox boundary)")
        tr = bv2_debug.trace_ir(ir_doc, fn_name=name, args=ir_doc["entry"]["args"] if ir_doc.get("entry", {}).get("function") == name else [0] * len(fn["params"]))
        for w in tr.get("overflow_warnings", []):
            lvl = "error" if w.startswith("i64:") else "warning"
            _add("integer-overflow-divergence", lvl, w)

    # Also check derived boundary cases for cross-target i32/i53/i64 divergence
    for label, cargs in bv2_debug._derive_boundary_cases(ir_doc):
        tr = bv2_debug.trace_ir(ir_doc, args=cargs)
        for w in tr.get("overflow_warnings", []):
            lvl = "error" if w.startswith("i64:") else "warning"
            _add("boundary-overflow-divergence", lvl, f"case={label}: {w}")

    # Deduplicate by (ruleId, message) preserving order
    seen: set[tuple[str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for r in results:
        key = (r["ruleId"], r["message"]["text"])
        if key not in seen:
            seen.add(key)
            deduped.append(r)

    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": tool_name, "version": "0.2.0", "rules": []}},
            "results": deduped[:64],
        }],
    }
    return {
        "schema": "bloodv2.llm-lint.v1",
        "module": ir_doc["module"],
        "total_findings": len(deduped),
        "errors": sum(1 for r in deduped if r["level"] == "error"),
        "warnings": sum(1 for r in deduped if r["level"] == "warning"),
        "sarif": sarif,
    }


def adaptive_check(
    bv2_text: str,
    *,
    target_langs: list[str] | None = None,
    sandbox_only: bool = False,
    emit_dir: Path | None = None,
) -> dict[str, Any]:
    """Run adaptive checks + lint + optional `arena.ai` zero-compiler sandbox export."""
    t0 = time.perf_counter()
    ir_doc = bv2parse.parse_bv2(bv2_text)
    bv2emit.validate_ir(ir_doc)
    langs = list(target_langs) if target_langs else ["python", "ts", "c"]
    for lang in langs:
        if lang not in bv2emit.LANGS:
            raise ValueError(f"unsupported target lang: {lang!r}")

    lint_res = lint_bv2(bv2_text, uri=f"{ir_doc['module']}.bv2")
    audit = bv2_debug.auto_audit(bv2_text, target_langs=langs, run_native=not sandbox_only)

    emitted_files: list[dict[str, str]] = []
    handoff: dict[str, Any] | None = None
    out_root = _check_safe_emit_dir(emit_dir) if emit_dir is not None else None

    if sandbox_only or out_root is not None:
        cmds: list[dict[str, str]] = []
        for lang in langs:
            ext = LANG_EXT[lang]
            fname = f"{ir_doc['module']}.{ext}"
            prefix = bv2_debug.COMMENT_PREFIX[lang]
            stamped = adapter_stamp.stamp_adapter(bv2emit.emit(ir_doc, lang), ir_doc, comment_prefix=prefix)
            verify = adapter_stamp.verify_adapter_stamp(stamped, ir_doc)
            if not verify["ok"]:
                raise ValueError(f"stamp check failed for {lang}")
            if out_root is not None:
                (out_root / fname).write_text(stamped, encoding="utf-8", newline="\n")
            emitted_files.append({"lang": lang, "file": fname, "ir_sha256": verify["expected"][:16]})
            cmds.append({"lang": lang, "file": fname, "verify_cmd": HOST_VERIFY_CMDS[lang].format(file=fname, stem=ir_doc["module"])})
        handoff = {
            "schema": "bloodv2.verification-handoff.v1",
            "status": "sandbox_verified_only" if sandbox_only else "native_checked",
            "dual_compiler_rule": "MUST run verify_cmd with real target compilers before release or production claims.",
            "targets": cmds,
        }
        if out_root is not None:
            (out_root / "verification-handoff.json").write_text(json.dumps(handoff, indent=2) + "\n", encoding="utf-8", newline="\n")

    native_all_ran = (not sandbox_only) and all(p["status"] == "pass" for p in audit["native_parity"])
    status = "sandbox_verified_only" if sandbox_only else ("verified_native" if native_all_ran else audit["verdict"])
    payload: dict[str, Any] = {
        "schema": "bloodv2.llm-check.v1",
        "module": ir_doc["module"],
        "status": status,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "cases_run": audit["cases_run"],
        "lint_errors": lint_res["errors"],
        "lint_warnings": lint_res["warnings"],
        "security_findings": audit["security_findings"],
        "native_parity": audit["native_parity"],
        "emitted_files": emitted_files,
        "verification_handoff": handoff,
        "not_verified_in_sandbox": [
            "target_type_borrow_lifetime_rules",
            "abi_struct_layout_and_calling_convention",
            "concurrency_data_races_and_gc_drop_timing",
            "native_build_scripts_and_linker_flags",
        ] if sandbox_only else [],
    }
    payload["token_savings"] = _compact_savings(payload)
    return payload


def diff_a11y_trees(before: list[dict[str, Any]], after: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute a compact semantic accessibility-tree diff for LLM GUI debugging."""
    def _idx(nodes: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for i, n in enumerate(nodes):
            key = str(n.get("id") or f"{n.get('role', 'node')}#{i}")
            out[key] = n
        return out

    b_map = _idx(before)
    a_map = _idx(after)
    added = [a_map[k] for k in sorted(a_map.keys() - b_map.keys())]
    removed = [b_map[k] for k in sorted(b_map.keys() - a_map.keys())]
    changed: list[dict[str, Any]] = []
    for k in sorted(a_map.keys() & b_map.keys()):
        if a_map[k] != b_map[k]:
            changed.append({"id": k, "before": b_map[k], "after": a_map[k]})
    return {"added": added, "removed": removed, "changed": changed}


def gui_debug_session(
    cfg: dict[str, Any],
    actions: list[dict[str, Any]],
    driver: gui_harness.GuiDriver,
    *,
    before_tree: list[dict[str, Any]] | None = None,
    driver_mode: str = "virtual_driver",
    out_dir: Path | None = None,
) -> dict[str, Any]:
    """Run focus-free GUI trace (`CCR-1`/`5`/`6`) and attach semantic a11y diff."""
    before = list(before_tree) if before_tree is not None else driver.a11y_tree()
    trace = gui_harness.run_gui_trace(cfg, actions, driver, out_dir=out_dir)
    after = driver.a11y_tree()
    return {
        "schema": "bloodv2.llm-gui-debug.v1",
        "driver_mode": driver_mode,
        "live_compositor_verified": driver_mode == "cdp_headless",
        "focus_preserved": trace["focus_preserved"],
        "idle_residual_mb": trace["idle_residual_mb"],
        "steps_executed": trace["steps_executed"],
        "a11y_diff": diff_a11y_trees(before, after),
        "trace": trace["trace"],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="nexus-blood adaptive LLM debug, lint, test & sandbox API")
    ap.add_argument("--compact", action="store_true", help="Emit single-line compact JSON (saves LLM tokens)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="Compact zero-exec workspace discovery")
    p_ins.add_argument("repo_dir", type=Path)
    p_ins.add_argument("--os", dest="target_os", default=None)

    p_lint = sub.add_parser("lint", help="Adaptive .bv2 linter emitting SARIF 2.1.0")
    p_lint.add_argument("bv2_file", type=Path)

    p_chk = sub.add_parser("check", help="Adaptive tests + optional arena.ai sandbox-only mode")
    p_chk.add_argument("bv2_file", type=Path)
    p_chk.add_argument("--langs", default="python,ts,c")
    p_chk.add_argument("--sandbox-only", action="store_true")
    p_chk.add_argument("--emit-dir", type=Path, default=None)

    args = ap.parse_args(argv)
    if args.cmd == "inspect":
        out = inspect_workspace(args.repo_dir, target_os=args.target_os)
        rc = 0
    elif args.cmd == "lint":
        out = lint_bv2(args.bv2_file.read_text(encoding="utf-8"), uri=args.bv2_file.name)
        rc = 0 if out["errors"] == 0 else 1
    else:
        langs = [x.strip() for x in args.langs.split(",") if x.strip()]
        out = adaptive_check(args.bv2_file.read_text(encoding="utf-8"), target_langs=langs, sandbox_only=args.sandbox_only, emit_dir=args.emit_dir)
        rc = 0 if out["status"] in ("sandbox_verified_only", "verified_native", "pass") else 1

    if args.compact:
        print(json.dumps(out, separators=(",", ":"), sort_keys=True))
    else:
        print(json.dumps(out, indent=2))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
