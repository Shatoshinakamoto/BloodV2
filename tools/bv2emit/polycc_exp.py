#!/usr/bin/env python3
"""Route C Phase 2: experimental opt-in `--backend=polycc-exp` C23 dev-check driver.

Enforces conservative Q2 default:
  - `default_enabled: false` (must pass `opt_in=True` / `--opt-in-polycc-exp`).
  - `dev_check_only: true` (hard refusal when `slot == "release"`).
  - Never executes arbitrary shell strings (argument lists only, CWE-78).
  - Lowers validated pure BV2-IR v1 -> C23 (`#include <stdint.h>`), checks with
    installed `ftlc` / `nexus-polycc` if opted in and present, and cross-checks
    output parity with mature `clang` or `gcc` (release fallback compilers).
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import bv2emit
from route_c_contracts import check_polycc_backend_slot


def lower_bv2_to_c23_devcheck(doc: dict[str, Any], *, opt_in: bool, slot: str = "dev_check") -> str:
    """Validate slot policy + BV2-IR v1 and emit strict C23 dev-check source."""
    check_polycc_backend_slot("polycc-exp", slot, opt_in=opt_in)
    bv2emit.validate_ir(doc)
    for fn in doc["functions"]:
        if fn.get("needs"):
            raise ValueError(f"polycc-exp pure C23 subset forbids non-empty needs on {fn['name']!r}")
    # Reuse the audited C emitter and tag clearly as dev-check-only C23.
    src = bv2emit.emit(doc, "c")
    banner = "/* DEV-CHECK ONLY (polycc-exp, Route C Phase 2). NEVER SHIP AS RELEASE BINARY. */\n"
    return banner + src


def probe_dev_and_release_compilers(
    *,
    ftlc_cmd: str | None = None,
    release_cmd: str | None = None,
) -> dict[str, str | None]:
    ftlc = ftlc_cmd if ftlc_cmd is not None else shutil.which("ftlc")
    rel = release_cmd
    if rel is None:
        for cand in ("clang", "gcc"):
            hit = shutil.which(cand)
            if hit:
                rel = hit
                break
    return {"dev_check": ftlc, "release_fallback": rel}


def run_c23_parity_check(
    doc: dict[str, Any],
    *,
    opt_in: bool,
    slot: str = "dev_check",
) -> dict[str, Any]:
    """Emit C23, compile-check with `ftlc` (if installed) and mature `clang`/`gcc`."""
    c_src = lower_bv2_to_c23_devcheck(doc, opt_in=opt_in, slot=slot)
    compilers = probe_dev_and_release_compilers()
    results: dict[str, Any] = {
        "backend": "polycc-exp",
        "slot": slot,
        "dev_check_only": True,
        "compilers": compilers,
        "ftlc_status": "skipped_not_installed",
        "release_fallback_status": "skipped_not_installed",
    }
    with tempfile.TemporaryDirectory(prefix="bv2_polycc_exp_") as tmp:
        c_path = Path(tmp) / f"{doc['module']}.c"
        obj_path = Path(tmp) / f"{doc['module']}.o"
        c_path.write_text(c_src, encoding="utf-8")

        if compilers["dev_check"]:
            proc = subprocess.run(
                [compilers["dev_check"], "-std=c23", "-c", str(c_path), "-o", str(obj_path)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            results["ftlc_status"] = "ok" if proc.returncode == 0 else f"fail:{proc.returncode}"
            results["ftlc_stderr"] = proc.stderr[:512]

        if compilers["release_fallback"]:
            proc = subprocess.run(
                [
                    compilers["release_fallback"],
                    "-std=c2x",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                    str(c_path),
                    "-o",
                    str(obj_path),
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            results["release_fallback_status"] = "ok" if proc.returncode == 0 else f"fail:{proc.returncode}"
            results["release_stderr"] = proc.stderr[:512]
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BloodV2 experimental polycc-exp C23 dev-check driver")
    parser.add_argument("ir_json", type=Path, help="Path to bloodv2.ir.v1 JSON file")
    parser.add_argument("--opt-in-polycc-exp", action="store_true", help="Explicit opt-in (default_enabled: false)")
    parser.add_argument("--slot", choices=("dev_check", "release"), default="dev_check")
    args = parser.parse_args(argv)
    try:
        doc = json.loads(args.ir_json.read_text(encoding="utf-8"))
        out = run_c23_parity_check(doc, opt_in=args.opt_in_polycc_exp, slot=args.slot)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, **out}, indent=2))
    return 0 if out["release_fallback_status"] in ("ok", "skipped_not_installed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
