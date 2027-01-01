#!/usr/bin/env python3
"""Route C Phase 1 & Phase 2 policy validators (stdlib only).

Validates:
  1. `foreign-surface-v1` descriptors (dynamic, zero static allow-list, explicit
     trust tiers, Tier 3 probe opt-in, no host install scripts).
  2. `gui-harness-contract-v1` run configs (CCR-1 focus-free enforcement, bounded
     steps/frames/bytes/timeout, default-deny egress, trace bundle caps).
  3. `--backend=polycc-exp` dev-check-only gate (default_enabled: false; hard
     refusal for release/production artifact slots).

Security controls: CWE-20, CWE-22, CWE-93 (\\Z anchored), CWE-400, OWASP LLM06.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
PKG_NAME_RE = re.compile(r"^[A-Za-z0-9@._/\-]{1,128}\Z")
VER_RE = re.compile(r"^[A-Za-z0-9._+\-]{1,64}\Z")
CAP_RE = re.compile(r"^[a-z][a-z0-9_.\-]{0,63}\Z")

VALID_ECOSYSTEMS = {"npm", "pypi", "crates", "go", "nuget", "maven", "c_abi", "wit"}
VALID_TRUST_TIERS = {"authoritative", "inferred", "runtime_verified", "opaque_unverified"}
VALID_BACKENDS = {
    "cdp_headless",
    "blood_ui_offscreen",
    "weston_headless",
    "xvfb_atspi",
    "win_vdd_uia",
    "macos_ax",
}
VALID_RELEASE_COMPILERS = {"clang", "gcc", "msvc", "rustc", "go", "node", "python"}
BLOCKED_RELEASE_BACKENDS = {"polycc-exp", "ftlc", "ftlc-dev-check", "ftl-ts-beta"}


def validate_foreign_surface(entry: Any) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise ValueError("foreign surface entry must be an object")
    if entry.get("schema") != "bloodv2.foreign-surface.v1":
        raise ValueError("schema must be 'bloodv2.foreign-surface.v1'")
    eco = entry.get("ecosystem")
    if eco not in VALID_ECOSYSTEMS:
        raise ValueError(f"unsupported ecosystem: {eco!r}")
    pkg = entry.get("package")
    if not isinstance(pkg, str) or not PKG_NAME_RE.fullmatch(pkg) or ".." in pkg:
        raise ValueError(f"invalid package name: {pkg!r}")
    ver = entry.get("version")
    if not isinstance(ver, str) or not VER_RE.fullmatch(ver):
        raise ValueError(f"invalid package version: {ver!r}")
    digest = entry.get("integrity_sha256")
    if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
        raise ValueError("integrity_sha256 must be 64 lowercase hex chars")
    if entry.get("host_install_scripts_ran") is True:
        raise ValueError("host install scripts are forbidden during discovery (CCR-6)")
    tier = entry.get("extraction_tier")
    if isinstance(tier, bool) or not isinstance(tier, int) or not (0 <= tier <= 5):
        raise ValueError(f"extraction_tier must be int 0..5, got {tier!r}")
    if tier in (3, 5) and entry.get("sandboxed") is not True:
        raise ValueError("extraction tiers 3 and 5 require sandboxed=true (CCR-6)")
    if tier == 3 and entry.get("opt_in_probe") is not True:
        raise ValueError("tier 3 runtime probing must be explicitly opted in (default: off)")
    trust = entry.get("trust_tier")
    if trust not in VALID_TRUST_TIERS:
        raise ValueError(f"invalid trust_tier: {trust!r}")
    if tier in (2, 3) and trust == "authoritative":
        raise ValueError("inferred/probed surfaces cannot claim authoritative trust")
    if entry.get("claims_sandbox_via_allow_ffi") is True:
        raise ValueError("allow_ffi is never a sandbox")
    for list_key in ("needs", "fails"):
        vals = entry.get(list_key)
        if not isinstance(vals, list) or len(vals) > 32:
            raise ValueError(f"{list_key} must be a list of <= 32 capabilities")
        for item in vals:
            if not isinstance(item, str) or not CAP_RE.fullmatch(item):
                raise ValueError(f"invalid capability token in {list_key}: {item!r}")
    symbols = entry.get("symbols")
    if not isinstance(symbols, list) or len(symbols) > 512:
        raise ValueError("symbols must be a list of <= 512 entries")
    for sym in symbols:
        if not isinstance(sym, dict) or not isinstance(sym.get("name"), str) or not sym["name"]:
            raise ValueError("each symbol must be an object with non-empty name")
        if "\n" in sym["name"] or "\r" in sym["name"] or "\x00" in sym["name"]:
            raise ValueError("control character in symbol name")
    return entry


def validate_gui_run_config(cfg: Any) -> dict[str, Any]:
    if not isinstance(cfg, dict):
        raise ValueError("gui harness config must be an object")
    if cfg.get("schema") != "bloodv2.gui-harness-contract.v1":
        raise ValueError("schema must be 'bloodv2.gui-harness-contract.v1'")
    backend = cfg.get("backend")
    if backend not in VALID_BACKENDS:
        raise ValueError(f"unknown gui backend: {backend!r}")
    if cfg.get("focus_free") is not True:
        raise ValueError("CCR-1 violation: GUI test runs must set focus_free=true")
    if cfg.get("hijack_physical_cursor") is True:
        raise ValueError("CCR-1 violation: physical cursor hijack is forbidden")
    if cfg.get("egress_policy", "deny") != "deny":
        raise ValueError("CCR-6 violation: egress_policy must be 'deny' for UI verification")
    limits = [
        ("max_steps", 1, 200),
        ("timeout_seconds", 1, 300),
        ("max_frames", 1, 500),
        ("max_frame_bytes", 1024, 52_428_800),
    ]
    for key, lo, hi in limits:
        val = cfg.get(key)
        if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
            raise ValueError(f"{key} must be int in {lo}..{hi}, got {val!r}")
    if cfg.get("idle_residual_mb", 0) != 0:
        raise ValueError("CCR-5 violation: idle_residual_mb must be 0 after teardown")
    return cfg


def check_polycc_backend_slot(backend: str, slot: str, *, opt_in: bool) -> dict[str, Any]:
    """Enforces Q2 conservative default: polycc-exp is opt-in and dev-check-only."""
    if slot not in ("dev_check", "release"):
        raise ValueError(f"unknown compiler slot: {slot!r}")
    if backend in BLOCKED_RELEASE_BACKENDS:
        if slot == "release":
            raise ValueError(
                f"backend {backend!r} is dev_check_only and hard-blocked from release builds"
            )
        if not opt_in:
            raise ValueError(f"backend {backend!r} requires explicit opt_in=True (default_enabled: false)")
        return {
            "backend": backend,
            "slot": slot,
            "dev_check_only": True,
            "allowed": True,
            "release_fallback_required": sorted(VALID_RELEASE_COMPILERS),
        }
    if slot == "release" and backend not in VALID_RELEASE_COMPILERS:
        raise ValueError(f"compiler {backend!r} is not an approved release compiler")
    return {
        "backend": backend,
        "slot": slot,
        "dev_check_only": False,
        "allowed": True,
    }


def load_schema_json(name: str) -> dict[str, Any]:
    if not name or "/" in name or "\\" in name or ".." in name:
        raise ValueError("invalid schema filename")
    path = Path(__file__).resolve().parents[2] / "schemas" / name
    return json.loads(path.read_text(encoding="utf-8"))
