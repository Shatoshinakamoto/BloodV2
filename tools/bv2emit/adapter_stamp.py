#!/usr/bin/env python3
"""Route C R4 / BV2-ENT-19: `@generated sha256:<ir-hash>` stamp & drift guard (stdlib only).

Prevents silent divergence between authoritative `bloodv2.ir.v1` JSON contracts
and generated native adapters (`.ts`, `.rs`, `.py`, `.c`, `.go`, etc.).
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

STAMP_RE = re.compile(r"@generated sha256:([0-9a-f]{64})\b")


def ir_canonical_sha256(ir_doc: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 over canonicalized BV2-IR JSON bytes."""
    payload = json.dumps(ir_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def stamp_adapter(source: str, ir_doc: dict[str, Any], *, comment_prefix: str = "//") -> str:
    """Prepend a deterministic `@generated sha256:<hex>` banner to generated source.

    Preserves mandatory line-1 directives (`#!...` shebangs, `#version ...` GLSL headers)
    by placing the banner immediately after line 1 (within `verify_adapter_stamp`'s 5-line window).
    """
    digest = ir_canonical_sha256(ir_doc)
    if comment_prefix == "json":
        obj = json.loads(source)
        if not isinstance(obj, dict):
            raise ValueError("JSON adapter stamping requires a JSON object root")
        obj_out = {"_generated_stamp": f"@generated sha256:{digest} — DO NOT EDIT BY HAND (BV2-ENT-19)", **obj}
        return json.dumps(obj_out, sort_keys=True, indent=2) + "\n"
    if comment_prefix not in ("//", "#", "--", ";", ";;", "/*", "!"):
        raise ValueError(f"unsupported comment prefix: {comment_prefix!r}")
    header = (
        f"/* @generated sha256:{digest} — DO NOT EDIT BY HAND (BV2-ENT-19) */\n"
        if comment_prefix == "/*"
        else f"{comment_prefix} @generated sha256:{digest} — DO NOT EDIT BY HAND (BV2-ENT-19)\n"
    )
    if source.startswith("#!") or source.startswith("#version "):
        first, sep, rest = source.partition("\n")
        return first + sep + header + rest
    return header + source


def verify_adapter_stamp(source: str, ir_doc: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed drift check returning match status + expected/found hashes."""
    expected = ir_canonical_sha256(ir_doc)
    stripped = source.lstrip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(source)
        except json.JSONDecodeError:
            return {"ok": False, "reason": "invalid_json", "expected": expected, "found": None}
        stamp_val = obj.get("_generated_stamp", "") if isinstance(obj, dict) else ""
        m = STAMP_RE.search(stamp_val) if isinstance(stamp_val, str) else None
    else:
        head = "\n".join(source.splitlines()[:5])
        m = STAMP_RE.search(head)
    if not m:
        return {"ok": False, "reason": "missing_stamp", "expected": expected, "found": None}
    found = m.group(1)
    if found != expected:
        return {"ok": False, "reason": "ir_drift", "expected": expected, "found": found}
    return {"ok": True, "reason": "match", "expected": expected, "found": found}
