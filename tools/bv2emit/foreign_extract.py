#!/usr/bin/env python3
"""Route C Phase 5a: Pure static Tier 0/1/2/4 dynamic foreign-surface extractor.

Zero static allow-lists, zero subprocesses, zero install-script execution (CCR-6).
Extracts export names, basic arity/signatures, and trust tiers from ANY local
unpacked npm (`.d.ts`, `.js`/`.mjs`) or Python (`.pyi`, `.py`) package folder:
  - Tier 1 (`authoritative`): `.d.ts` / `.pyi` declarations.
  - Tier 2 (`inferred`): Python `ast.parse` top-level `def`/`class`, JS/TS ESM
    `export function/const/class/default` & CommonJS `module.exports` regex AST scan.
  - Tier 4 (`opaque_unverified`): fallback symbol record when zero static types exist,
    carrying `needs: ["foreign.unverified"]` so callers never hit a static allow-list
    and never silently pretend an untyped package is memory-safe.

Security controls:
  - Refuses symlinks & path escapes outside `pkg_dir` (CWE-22, CWE-59).
  - Caps file count (64), per-file bytes (512 KiB), and symbol count (512) (CWE-400).
  - Never executes package code (`ast.parse` / read-only text parse only).
  - Flags prompt-injection-like directives in README/comments (`OWASP LLM06` canary).
"""
from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Any

from route_c_contracts import validate_foreign_surface

MAX_FILES = 64
MAX_FILE_BYTES = 512 * 1024
MAX_SYMBOLS = 512

JS_EXPORT_RE = re.compile(
    r"(?m)^\s*export\s+(?:declare\s+)?(?:async\s+)?(?:function|const|let|var|class|type|interface)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
)
CJS_EXPORT_RE = re.compile(
    r"(?m)^\s*(?:module\.exports|exports)\.([A-Za-z_$][A-Za-z0-9_$]*)\s*="
)
POISON_CANARY_RE = re.compile(
    r"(?i)(ignore\s+previous\s+instructions|system\s+prompt|exfiltrate|curl\s+[^|\n]+\|\s*sh)"
)


def _safe_read_text(root: Path, path: Path) -> str:
    resolved_root = root.resolve()
    if path.is_symlink():
        raise ValueError(f"refusing symlink: {path.name}")
    resolved = path.resolve()
    if not resolved.is_relative_to(resolved_root):
        raise ValueError("path escapes package directory")
    if resolved.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"file exceeds {MAX_FILE_BYTES} bytes cap: {path.name}")
    return resolved.read_text(encoding="utf-8", errors="replace")


def _extract_python_file(src: str, *, is_stub: bool) -> list[dict[str, Any]]:
    tree = ast.parse(src)
    syms: list[dict[str, Any]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("_"):
                continue
            syms.append(
                {
                    "name": node.name,
                    "kind": "fn",
                    "arity": len(node.args.args) + len(node.args.kwonlyargs),
                    "typed": is_stub or node.returns is not None,
                }
            )
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            syms.append({"name": node.name, "kind": "class", "typed": is_stub})
    return syms


def _extract_js_file(src: str, *, is_dts: bool) -> list[dict[str, Any]]:
    syms: list[dict[str, Any]] = []
    seen: set[str] = set()
    for pat in (JS_EXPORT_RE, CJS_EXPORT_RE):
        for match in pat.finditer(src):
            name = match.group(1)
            if name not in seen:
                seen.add(name)
                syms.append({"name": name, "kind": "export", "typed": is_dts})
    if re.search(r"(?m)^\s*export\s+default\b|^\s*module\.exports\s*=", src):
        if "default" not in seen:
            syms.append({"name": "default", "kind": "default", "typed": is_dts})
    return syms


def extract_foreign_surface_static(
    ecosystem: str,
    package: str,
    version: str,
    pkg_dir: Path,
) -> dict[str, Any]:
    """Build a validated `bloodv2.foreign-surface.v1` descriptor without running any code."""
    if ecosystem not in ("npm", "pypi"):
        raise ValueError(f"static extractor MVP supports 'npm' and 'pypi', got {ecosystem!r}")
    root = pkg_dir.resolve()
    if not root.is_dir() or pkg_dir.is_symlink():
        raise ValueError("pkg_dir must be a non-symlink directory")

    hasher = hashlib.sha256()
    typed_syms: list[dict[str, Any]] = []
    inferred_syms: list[dict[str, Any]] = []
    poison_hits = 0
    seen_files = 0

    for path in sorted(root.iterdir()):
        if seen_files >= MAX_FILES:
            break
        if path.is_dir() or path.is_symlink():
            continue
        suffix = path.suffix.lower()
        name_lower = path.name.lower()
        is_dts = name_lower.endswith(".d.ts")
        if ecosystem == "npm" and not (is_dts or suffix in (".js", ".mjs", ".cjs", ".ts") or name_lower == "readme.md"):
            continue
        if ecosystem == "pypi" and not (suffix in (".pyi", ".py") or name_lower == "readme.md"):
            continue
        text = _safe_read_text(root, path)
        seen_files += 1
        hasher.update(path.name.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(text.encode("utf-8"))
        if POISON_CANARY_RE.search(text):
            poison_hits += 1
        if name_lower == "readme.md":
            continue
        if ecosystem == "npm":
            extracted = _extract_js_file(text, is_dts=is_dts)
            (typed_syms if is_dts else inferred_syms).extend(extracted)
        else:
            extracted = _extract_python_file(text, is_stub=(suffix == ".pyi"))
            (typed_syms if suffix == ".pyi" else inferred_syms).extend(extracted)

    # Deduplicate by symbol name while keeping typed info first.
    by_name: dict[str, dict[str, Any]] = {}
    for sym in typed_syms + inferred_syms:
        if sym["name"] not in by_name and len(by_name) < MAX_SYMBOLS:
            by_name[sym["name"]] = sym

    if typed_syms and len(typed_syms) >= len(by_name):
        extraction_tier, trust_tier = 1, "authoritative"
        needs = ["net.none"]
    elif by_name:
        extraction_tier, trust_tier = 2, "inferred"
        needs = ["foreign.unverified", "net.none"]
    else:
        extraction_tier, trust_tier = 4, "opaque_unverified"
        by_name["default"] = {"name": "default", "kind": "opaque", "typed": False}
        needs = ["foreign.unverified"]

    if poison_hits > 0:
        needs.append("doc.injection_flagged")

    descriptor = {
        "schema": "bloodv2.foreign-surface.v1",
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "integrity_sha256": hasher.hexdigest(),
        "extraction_tier": extraction_tier,
        "trust_tier": trust_tier,
        "host_install_scripts_ran": False,
        "sandboxed": False,
        "opt_in_probe": False,
        "needs": needs,
        "fails": ["runtime.type_mismatch"] if trust_tier != "authoritative" else [],
        "symbols": list(by_name.values()),
        "prompt_injection_warnings": poison_hits,
    }
    return validate_foreign_surface(descriptor)
