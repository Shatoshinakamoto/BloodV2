#!/usr/bin/env python3
"""BV2-ENT-12: 20-module BV2-IR v1/v2 vs. polycc (`ftlc`) cross-check parity runner.

Reuses:
  - `bv2emit.validate_ir` / `bv2emit.emit` for `bloodv2.ir.v1` modules
  - `bv2ir_v2.validate_ir_v2` / `bv2ir_v2.emit_v2` for `bloodv2.ir.v2` modules
  - `polycc_exp.lower_bv2_to_c23_devcheck` / `polycc_exp.probe_dev_and_release_compilers`
  - `route_c_contracts.check_polycc_backend_slot`

Security & honesty controls (`CCR-6`, Q2 conservative default):
  - `default_enabled = False`; explicit `opt_in=True` / `--opt-in-polycc-exp` required.
  - Hard refusal for `slot == "release"` (dev-check-only).
  - Pure stdlib, argv-only `subprocess.run(..., shell=False, timeout=...)` (`CWE-78`).
  - Never fabricates `ftlc` results: reports `ftlc_status: "skipped_not_installed"` and
    `live_ftlc_verified: False` whenever the `ftlc` binary is absent on the host.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import bv2ir_v2
from polycc_exp import lower_bv2_to_c23_devcheck, probe_dev_and_release_compilers
from route_c_contracts import check_polycc_backend_slot

REPORT_SCHEMA = "bloodv2.polycc-parity-report.v1"
DEFAULT_ENABLED = False
DEVCHECK_BANNER = "/* DEV-CHECK ONLY (polycc-exp, Route C Phase 2). NEVER SHIP AS RELEASE BINARY. */\n"


def _v1_module(
    module: str,
    fn_name: str,
    params: list[tuple[str, str]],
    body: dict[str, Any],
    args: list[int],
    *,
    require_nonneg_param: str | None = None,
) -> dict[str, Any]:
    requires: list[dict[str, Any]] = []
    if require_nonneg_param is not None:
        requires.append(
            {"op": ">=", "left": {"kind": "var", "name": require_nonneg_param}, "right": {"kind": "int", "value": 0}}
        )
    return {
        "schema": "bloodv2.ir.v1",
        "module": module,
        "functions": [
            {
                "name": fn_name,
                "params": [{"name": name, "type": typ} for name, typ in params],
                "return_type": "i64",
                "requires": requires,
                "needs": [],
                "fails": [],
                "body": body,
            }
        ],
        "entry": {"function": fn_name, "args": args},
    }


def _v2_module(
    module: str,
    fn_name: str,
    overflow_mode: str,
    start: int,
    end: int,
    structs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "schema": "bloodv2.ir.v2",
        "module": module,
        "overflow_mode": overflow_mode,
        "structs": structs or [],
        "functions": [
            {
                "name": fn_name,
                "params": [],
                "return_type": "Result<i64, ErrCode>",
                "needs": [],
                "fails": [],
                "body": {"kind": "for_range", "start": start, "end": end},
            }
        ],
    }


def _var(name: str) -> dict[str, Any]:
    return {"kind": "var", "name": name}


def _lit(value: int) -> dict[str, Any]:
    return {"kind": "int", "value": value}


def _bin(kind: str, left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {"kind": kind, "left": left, "right": right}


def build_sample_modules() -> list[dict[str, Any]]:
    """Return 20 deterministic BV2-IR modules (14 v1 + 6 v2) for cross-compiler parity checks."""
    return [
        # --- 14 BV2-IR v1 modules ---
        _v1_module("mod_01_add", "sum_two", [("a", "i64"), ("b", "i64")], _bin("add", _var("a"), _var("b")), [3, 4], require_nonneg_param="a"),
        _v1_module("mod_02_sub", "delta_val", [("hi", "i64"), ("lo", "i64")], _bin("sub", _var("hi"), _var("lo")), [15, 7], require_nonneg_param="lo"),
        _v1_module("mod_03_mul", "area_rect", [("w", "i64"), ("h", "i64")], _bin("mul", _var("w"), _var("h")), [6, 9], require_nonneg_param="w"),
        _v1_module("mod_04_affine", "weighted_score", [("base", "i64"), ("bonus", "i64"), ("weight", "i64")], _bin("add", _var("base"), _bin("mul", _var("bonus"), _var("weight"))), [100, 7, 6], require_nonneg_param="weight"),
        _v1_module("mod_05_poly2", "quad_step", [("x", "i64"), ("c", "i64")], _bin("add", _bin("mul", _var("x"), _var("x")), _var("c")), [5, 11], require_nonneg_param="x"),
        _v1_module("mod_06_energy", "kinetic_scaled", [("m", "i64"), ("v", "i64")], _bin("mul", _var("m"), _bin("mul", _var("v"), _var("v"))), [2, 8], require_nonneg_param="m"),
        _v1_module("mod_07_fee", "net_fee", [("gross", "i64"), ("rate", "i64"), ("rebate", "i64")], _bin("sub", _bin("mul", _var("gross"), _var("rate")), _var("rebate")), [1000, 2, 50], require_nonneg_param="gross"),
        _v1_module("mod_08_shard", "shard_bytes", [("data_k", "i64"), ("stripe_sz", "i64"), ("meta", "i64")], _bin("add", _bin("mul", _var("data_k"), _var("stripe_sz")), _var("meta")), [8, 4096, 64], require_nonneg_param="data_k"),
        _v1_module("mod_09_uplink", "uplink_budget", [("cap", "i64"), ("used", "i64"), ("burst", "i64")], _bin("add", _bin("sub", _var("cap"), _var("used")), _var("burst")), [500, 120, 40], require_nonneg_param="cap"),
        _v1_module("mod_10_tbw", "wear_units", [("writes", "i64"), ("waf", "i64")], _bin("mul", _var("writes"), _var("waf")), [1024, 3], require_nonneg_param="waf"),
        _v1_module("mod_11_kv_batch", "kv_tokens", [("batch", "i64"), ("ctx", "i64"), ("extra", "i64")], _bin("add", _bin("mul", _var("batch"), _var("ctx")), _var("extra")), [4, 2048, 128], require_nonneg_param="batch"),
        _v1_module("mod_12_mttdl", "margin_step", [("headroom", "i64"), ("penalty", "i64")], _bin("sub", _var("headroom"), _bin("mul", _var("penalty"), _lit(2))), [900, 35], require_nonneg_param="headroom"),
        _v1_module("mod_13_root_budget", "budget_left", [("total", "i64"), ("fixed", "i64"), ("var_cost", "i64")], _bin("sub", _bin("sub", _var("total"), _var("fixed")), _var("var_cost")), [1000, 250, 150], require_nonneg_param="total"),
        _v1_module("mod_14_mix", "mix_hash_step", [("a", "i64"), ("b", "i64"), ("c", "i64")], _bin("add", _bin("mul", _var("a"), _lit(31)), _bin("sub", _var("b"), _var("c"))), [7, 42, 9], require_nonneg_param="a"),
        # --- 6 BV2-IR v2 modules ---
        _v2_module("mod_15_v2_checked", "sum_checked", "checked_trap", 0, 10),
        _v2_module("mod_16_v2_sat", "sum_saturating", "saturating", 1, 25, [{"name": "pair_t", "fields": [{"name": "a", "type": "i64"}, {"name": "b", "type": "bool"}]}]),
        _v2_module("mod_17_v2_wrap", "sum_wrapping", "wrapping_twos_complement", 0, 100),
        _v2_module("mod_18_v2_window", "sum_window", "checked_trap", 5, 50, [{"name": "bounds_t", "fields": [{"name": "lo", "type": "i64"}, {"name": "hi", "type": "i64"}]}]),
        _v2_module("mod_19_v2_unit", "sum_unit", "saturating", 0, 1),
        _v2_module("mod_20_v2_empty", "sum_empty", "wrapping_twos_complement", 10, 10),
    ]


def probe_polycc_compilers(
    *,
    ftlc_cmd: str | None = None,
    clang_cmd: str | None = None,
    gcc_cmd: str | None = None,
) -> dict[str, str | None]:
    """Probe `ftlc` (via `polycc_exp`), `nexus-polycc`, `clang`, and `gcc` cleanly."""
    base = probe_dev_and_release_compilers(ftlc_cmd=ftlc_cmd)
    nexus_polycc = shutil.which("nexus-polycc")
    clang_path = clang_cmd if clang_cmd is not None else shutil.which("clang")
    gcc_path = gcc_cmd if gcc_cmd is not None else shutil.which("gcc")
    return {
        "ftlc": base["dev_check"],
        "nexus_polycc": nexus_polycc,
        "clang": clang_path,
        "gcc": gcc_path,
    }


def lower_module_to_c23_devcheck(doc: dict[str, Any], *, opt_in: bool, slot: str = "dev_check") -> str:
    """Lower a validated BV2-IR v1 or v2 module into dev-check-only C23 source."""
    check_polycc_backend_slot("polycc-exp", slot, opt_in=opt_in)
    bv2ir_v2.validate_ir_v2(doc)
    schema = doc.get("schema")
    if schema == "bloodv2.ir.v1":
        return lower_bv2_to_c23_devcheck(doc, opt_in=opt_in, slot=slot)
    if schema == "bloodv2.ir.v2":
        for fn in doc["functions"]:
            if fn.get("needs"):
                raise ValueError(f"polycc-exp pure C23 subset forbids non-empty needs on {fn['name']!r}")
        return DEVCHECK_BANNER + bv2ir_v2.emit_v2(doc, "c")
    raise ValueError(f"unsupported IR schema: {schema!r}")


def _compile_object(exe: str, flags: list[str], c_path: Path, obj_path: Path, timeout_s: float) -> dict[str, Any]:
    if obj_path.exists():
        obj_path.unlink()
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [exe, *flags, "-c", str(c_path), "-o", str(obj_path)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "ms": round((time.perf_counter() - t0) * 1000.0, 2), "obj_bytes": 0, "stderr": "compile timed out"}
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    obj_bytes = obj_path.stat().st_size if (proc.returncode == 0 and obj_path.is_file()) else 0
    return {
        "status": "ok" if proc.returncode == 0 else f"fail:{proc.returncode}",
        "ms": elapsed_ms,
        "obj_bytes": obj_bytes,
        "stderr": proc.stderr[:256] if proc.returncode != 0 else "",
    }


def run_polycc_parity_matrix(
    modules: list[dict[str, Any]] | None = None,
    *,
    opt_in: bool = False,
    slot: str = "dev_check",
    ftlc_cmd: str | None = None,
    clang_cmd: str | None = None,
    gcc_cmd: str | None = None,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Cross-check BV2-IR v1/v2 modules across `ftlc` (if installed), `clang`, and `gcc`."""
    check_polycc_backend_slot("polycc-exp", slot, opt_in=opt_in)
    selected = list(modules) if modules is not None else build_sample_modules()
    if not selected:
        raise ValueError("modules list must not be empty")

    compilers = probe_polycc_compilers(ftlc_cmd=ftlc_cmd, clang_cmd=clang_cmd, gcc_cmd=gcc_cmd)
    v1_count = sum(1 for m in selected if m.get("schema") == "bloodv2.ir.v1")
    v2_count = sum(1 for m in selected if m.get("schema") == "bloodv2.ir.v2")

    rows: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    ftlc_passed = 0
    ftlc_skipped = 0
    ftlc_failed = 0

    with tempfile.TemporaryDirectory(prefix="bv2_polycc_parity_") as tmp:
        tmp_path = Path(tmp)
        for doc in selected:
            c_src = lower_module_to_c23_devcheck(doc, opt_in=opt_in, slot=slot)
            src_sha = hashlib.sha256(c_src.encode("utf-8")).hexdigest()
            mod_name = doc["module"]
            c_path = tmp_path / f"{mod_name}.c"
            c_path.write_text(c_src, encoding="utf-8", newline="\n")

            if compilers["ftlc"]:
                ftlc_res = _compile_object(compilers["ftlc"], ["-std=c23"], c_path, tmp_path / f"{mod_name}.ftlc.o", timeout_s)
                if ftlc_res["status"] == "ok":
                    ftlc_passed += 1
                else:
                    ftlc_failed += 1
            else:
                ftlc_skipped += 1
                ftlc_res = {"status": "skipped_not_installed", "ms": None, "obj_bytes": 0, "stderr": ""}

            clang_res = (
                _compile_object(compilers["clang"], ["-std=c2x", "-Wall", "-Wextra", "-Werror"], c_path, tmp_path / f"{mod_name}.clang.o", timeout_s)
                if compilers["clang"]
                else {"status": "skipped_not_installed", "ms": None, "obj_bytes": 0, "stderr": ""}
            )
            gcc_res = (
                _compile_object(compilers["gcc"], ["-std=c2x", "-Wall", "-Wextra", "-Werror"], c_path, tmp_path / f"{mod_name}.gcc.o", timeout_s)
                if compilers["gcc"]
                else {"status": "skipped_not_installed", "ms": None, "obj_bytes": 0, "stderr": ""}
            )

            statuses = (ftlc_res["status"], clang_res["status"], gcc_res["status"])
            any_fail = any(s not in ("ok", "skipped_not_installed") for s in statuses)
            if any_fail:
                failed += 1
                parity_status = "fail"
            else:
                passed += 1
                if ftlc_res["status"] == "ok" and ("ok" in (clang_res["status"], gcc_res["status"])):
                    parity_status = "ftlc_and_release_ok"
                elif clang_res["status"] == "ok" and gcc_res["status"] == "ok":
                    parity_status = "clang_gcc_ok"
                elif clang_res["status"] == "ok":
                    parity_status = "clang_only_ok"
                elif gcc_res["status"] == "ok":
                    parity_status = "gcc_only_ok"
                else:
                    parity_status = "no_compilers_installed"

            rows.append(
                {
                    "module": mod_name,
                    "schema": doc["schema"],
                    "source_sha256": src_sha,
                    "ftlc": ftlc_res,
                    "clang": clang_res,
                    "gcc": gcc_res,
                    "parity_status": parity_status,
                }
            )

    live_ftlc_verified = bool(compilers["ftlc"]) and ftlc_skipped == 0 and ftlc_failed == 0 and ftlc_passed == len(selected)
    if not compilers["ftlc"]:
        speedup_status = "not_measured_ftlc_absent"
        speedup_ratio: float | None = None
    elif not live_ftlc_verified:
        speedup_status = "not_measured_ftlc_incomplete"
        speedup_ratio = None
    else:
        ftlc_total = sum(r["ftlc"]["ms"] for r in rows if r["ftlc"]["ms"] is not None)
        rel_totals = [
            sum(r[name]["ms"] for r in rows if r[name]["ms"] is not None)
            for name in ("clang", "gcc")
            if all(r[name]["status"] == "ok" and r[name]["ms"] is not None for r in rows)
        ]
        if rel_totals and ftlc_total > 0:
            speedup_ratio = round(min(rel_totals) / ftlc_total, 2)
            speedup_status = "pass_ge_2x" if speedup_ratio >= 2.0 else "below_2x_gate"
        else:
            speedup_ratio = None
            speedup_status = "not_measured_release_absent"

    return {
        "schema": REPORT_SCHEMA,
        "backend": "polycc-exp",
        "default_enabled": DEFAULT_ENABLED,
        "slot": slot,
        "dev_check_only": True,
        "compilers": compilers,
        "module_count": len(selected),
        "v1_count": v1_count,
        "v2_count": v2_count,
        "passed_modules": passed,
        "failed_modules": failed,
        "ftlc_passed_modules": ftlc_passed,
        "ftlc_failed_modules": ftlc_failed,
        "ftlc_skipped_modules": ftlc_skipped,
        "live_ftlc_verified": live_ftlc_verified,
        "speedup_ratio_vs_release": speedup_ratio,
        "speedup_gate_2x_status": speedup_status,
        "modules": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BloodV2 BV2-ENT-12 20-module BV2-IR v1/v2 vs polycc parity runner")
    parser.add_argument("--opt-in-polycc-exp", action="store_true", help="Explicit opt-in (default_enabled: false)")
    parser.add_argument("--slot", choices=("dev_check", "release"), default="dev_check")
    parser.add_argument("--max-modules", type=int, default=20, help="Limit module count (1..20)")
    args = parser.parse_args(argv)
    if not (1 <= args.max_modules <= 20):
        print(json.dumps({"ok": False, "error": "max-modules must be in 1..20"}), file=sys.stderr)
        return 2
    try:
        report = run_polycc_parity_matrix(
            build_sample_modules()[: args.max_modules],
            opt_in=args.opt_in_polycc_exp,
            slot=args.slot,
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps({"ok": report["failed_modules"] == 0, **report}, indent=2))
    return 0 if report["failed_modules"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
