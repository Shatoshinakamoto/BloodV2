#!/usr/bin/env python3
"""BV2-ENT-11 & BV2-ENT-15: Two-build SHA-256 deterministic reproducibility gate."""
from __future__ import annotations

import ast
import hashlib
from typing import Any

from bv2ir_v2 import emit_v2


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_two_build_repro(doc: dict[str, Any], targets: tuple[str, ...] = ("python", "ts", "c", "rust", "go")) -> dict[str, Any]:
    results: dict[str, dict[str, Any]] = {}
    all_ok = True
    for tgt in targets:
        b1 = emit_v2(doc, tgt)
        b2 = emit_v2(doc, tgt)
        h1, h2 = sha256_text(b1), sha256_text(b2)
        match = (h1 == h2)
        if tgt == "python":
            ast.parse(b1)
        if not match:
            all_ok = False
        results[tgt] = {"sha256": h1, "deterministic": match}
    return {"ok": all_ok, "targets": results}
