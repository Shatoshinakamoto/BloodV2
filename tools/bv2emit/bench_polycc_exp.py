#!/usr/bin/env python3
"""Route C Phase 3: Cold vs. warm compiler latency benchmark (Abrash rule).

Measures installed compilers (`ftlc`, `clang`, `gcc`) separately for cold and warm
compile-to-object latency and output object byte size on a pure BV2-IR v1 -> C23 module.
Never fabricates measurements for uninstalled compilers (marks `not_installed`).
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

import bv2emit
from polycc_exp import lower_bv2_to_c23_devcheck

BENCH_IR: dict[str, Any] = {
    "schema": "bloodv2.ir.v1",
    "module": "route_c_bench_leaf",
    "functions": [
        {
            "name": "mix_score",
            "params": [{"name": "a", "type": "i64"}, {"name": "b", "type": "i64"}, {"name": "c", "type": "i64"}],
            "return_type": "i64",
            "requires": [{"left": {"kind": "var", "name": "a"}, "op": ">=", "right": {"kind": "int", "value": 0}}],
            "needs": [],
            "fails": [],
            "body": {
                "kind": "add",
                "left": {"kind": "mul", "left": {"kind": "var", "name": "a"}, "right": {"kind": "var", "name": "b"}},
                "right": {"kind": "var", "name": "c"},
            },
        }
    ],
    "entry": {"function": "mix_score", "args": [7, 11, 3]},
}


def measure_compiler(name: str, args_template: list[str], c_src: str) -> dict[str, Any]:
    exe = shutil.which(name)
    if not exe:
        return {"compiler": name, "status": "not_installed"}
    with tempfile.TemporaryDirectory(prefix=f"bv2_bench_{name}_") as tmp:
        c_path = Path(tmp) / "leaf.c"
        obj_path = Path(tmp) / "leaf.o"
        c_path.write_text(c_src, encoding="utf-8")
        cmd = [exe] + [a.replace("{c}", str(c_path)).replace("{o}", str(obj_path)) for a in args_template]

        t0 = time.perf_counter()
        p_cold = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        cold_ms = (time.perf_counter() - t0) * 1000.0
        if p_cold.returncode != 0:
            return {"compiler": name, "status": f"fail:{p_cold.returncode}", "stderr": p_cold.stderr[:256]}

        warm_samples: list[float] = []
        for _ in range(3):
            t1 = time.perf_counter()
            subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=True)
            warm_samples.append((time.perf_counter() - t1) * 1000.0)
        return {
            "compiler": name,
            "status": "ok",
            "cold_ms": round(cold_ms, 2),
            "warm_median_ms": round(sorted(warm_samples)[1], 2),
            "obj_bytes": obj_path.stat().st_size,
        }


def run_benchmark() -> dict[str, Any]:
    c_src = lower_bv2_to_c23_devcheck(BENCH_IR, opt_in=True, slot="dev_check")
    t0 = time.perf_counter()
    bv2emit.validate_ir(BENCH_IR)
    _ = bv2emit.emit(BENCH_IR, "c")
    emit_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "schema": "bloodv2.route-c-bench.v1",
        "bv2_emit_ms": emit_ms,
        "compilers": [
            measure_compiler("ftlc", ["-std=c23", "-c", "{c}", "-o", "{o}"], c_src),
            measure_compiler("clang", ["-std=c2x", "-O2", "-c", "{c}", "-o", "{o}"], c_src),
            measure_compiler("gcc", ["-std=c2x", "-O2", "-c", "{c}", "-o", "{o}"], c_src),
        ],
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
