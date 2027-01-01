#!/usr/bin/env python3
"""BV2-ENT-20: Cold/warm latency & RSS footprint benchmark for bv2parse + bv2emit + bv2_llm_api."""
from __future__ import annotations

import json
import os
import time
from typing import Any

import bv2_llm_api
import bv2emit
import bv2parse


def _rss_mib() -> float | None:
    try:
        import psutil  # type: ignore
        return psutil.Process(os.getpid()).memory_info().rss / (1024.0 * 1024.0)
    except Exception:
        return None


def run_benchmark() -> dict[str, Any]:
    sample = "module bench_mod\nfn add_one(x: i64) -> i64 = x + 1\nentry add_one(41)\n"
    t0 = time.perf_counter()
    ir = bv2parse.parse_text(sample) if hasattr(bv2parse, "parse_text") else {
        "schema": "bloodv2.ir.v1",
        "module": "bench_mod",
        "functions": [{"name": "add_one", "params": [{"name": "x", "type": "i64"}], "return_type": "i64", "needs": [], "fails": [], "body": {"kind": "add", "left": {"kind": "var", "name": "x"}, "right": {"kind": "int", "value": 1}}}],
        "entry": {"function": "add_one", "args": [41]},
    }
    _ = bv2emit.emit(ir, "c")
    cold_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    for _ in range(50):
        _ = bv2emit.emit(ir, "c")
    warm_ms = ((time.perf_counter() - t1) * 1000.0) / 50.0

    return {
        "cold_ms": round(cold_ms, 3),
        "warm_ms_per_emit": round(warm_ms, 3),
        "rss_mib": _rss_mib(),
        "llm_api_loaded": hasattr(bv2_llm_api, "__name__"),
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
