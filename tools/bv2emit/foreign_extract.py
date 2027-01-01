#!/usr/bin/env python3
"""Route C Phase 5a / BV2-ENT-18: Pure static multi-ecosystem foreign-surface extractor.

Zero static allow-lists, zero subprocesses, zero install-script execution (CCR-6).
Extracts export names, basic arity/signatures, and trust tiers from ANY local unpacked
package directory across 7 ecosystems:
  - `npm`    (`.d.ts` Tier 1 authoritative; `.js`/`.mjs`/`.cjs`/`.ts` Tier 2 inferred)
  - `pypi`   (`.pyi` Tier 1 authoritative; `.py` AST Tier 2 inferred)
  - `crates` (`pub fn`/`struct`/`enum`/`trait`/`type` from `.rs`, Tier 2 inferred)
  - `go`     (exported uppercase `func`/`type` from `.go`, Tier 2 inferred)
  - `c_abi`  (function prototypes & `typedef`/`struct`/`enum` from `.h`/`.hpp`, Tier 2 inferred)
  - `nuget`  (`.NET` XML doc `<member name="M:|T:|P:|F:...">`, Tier 1 authoritative; rejects DTD/ENTITY CWE-611)
  - `wit`    (WebAssembly Component Model `.wit` `interface`/`func`/`record`/`enum`/`variant`, Tier 1 authoritative)

Fallback Tier 4 (`opaque_unverified`) carries `needs: ["foreign.unverified"]` when zero
static declarations are found.

Security controls:
  - Refuses symlinks & path escapes outside `pkg_dir` (CWE-22, CWE-59).
  - Refuses XML DTD / entity expansion payloads before parsing `.NET` XML docs (CWE-611).
  - Caps file count (64), per-file bytes (512 KiB), and symbol count (512) (CWE-400).
  - Never executes package code (`ast.parse` / read-only text parse only).
  - Flags prompt-injection-like directives in README/comments (`OWASP LLM06` canary).
"""
from __future__ import annotations

import ast
import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from route_c_contracts import validate_foreign_surface

MAX_FILES = 64
MAX_FILE_BYTES = 512 * 1024
MAX_SYMBOLS = 512
SUPPORTED_ECOSYSTEMS = ("npm", "pypi", "crates", "go", "c_abi", "nuget", "wit")

JS_EXPORT_RE = re.compile(
    r"(?m)^\s*export\s+(?:declare\s+)?(?:async\s+)?(?:function|const|let|var|class|type|interface)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
)
CJS_EXPORT_RE = re.compile(
    r"(?m)^\s*(?:module\.exports|exports)\.([A-Za-z_$][A-Za-z0-9_$]*)\s*="
)
RUST_PUB_RE = re.compile(
    r"(?m)^\s*pub(?:\(crate\))?\s+(?:unsafe\s+)?(?:async\s+)?(?:extern\s+\"[^\"]+\"\s+)?(fn|struct|enum|trait|type|const)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
GO_EXPORT_RE = re.compile(
    r"(?m)^\s*(func|type)\s+(?:\([^)]*\)\s*)?([A-Z][A-Za-z0-9_]*)\b"
)
C_PROTO_RE = re.compile(
    r"(?m)^\s*(?:extern\s+)?(?:[A-Za-z_][A-Za-z0-9_\s\*]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*;"
)
C_TYPE_RE = re.compile(
    r"(?m)^\s*(?:typedef\s+)?(struct|enum|union)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
WIT_ITEM_RE = re.compile(
    r"(?m)^\s*(?:export\s+)?(interface|record|enum|variant|resource|flags|world)\s+([a-z][a-z0-9\-]*)\b"
)
WIT_FUNC_RE = re.compile(
    r"(?m)^\s*([a-z][a-z0-9\-]*)\s*:\s*func\s*\("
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


def _extract_rust_file(src: str) -> list[dict[str, Any]]:
    syms: list[dict[str, Any]] = []
    seen: set[str] = set()
    for kind, name in RUST_PUB_RE.findall(src):
        if name not in seen:
            seen.add(name)
            syms.append({"name": name, "kind": kind, "typed": True})
    return syms


def _extract_go_file(src: str) -> list[dict[str, Any]]:
    syms: list[dict[str, Any]] = []
    seen: set[str] = set()
    for kind, name in GO_EXPORT_RE.findall(src):
        if name not in seen:
            seen.add(name)
            syms.append({"name": name, "kind": kind, "typed": True})
    return syms


def _extract_c_header(src: str) -> list[dict[str, Any]]:
    syms: list[dict[str, Any]] = []
    seen: set[str] = set()
    c_keywords = {"if", "for", "while", "switch", "return", "sizeof", "typedef"}
    for match in C_PROTO_RE.finditer(src):
        name = match.group(1)
        if name not in c_keywords and name not in seen:
            seen.add(name)
            syms.append({"name": name, "kind": "fn", "typed": False})
    for kind, name in C_TYPE_RE.findall(src):
        if name not in c_keywords and name not in seen:
            seen.add(name)
            syms.append({"name": name, "kind": kind, "typed": False})
    return syms


def _extract_dotnet_xml(src: str) -> list[dict[str, Any]]:
    low = src.lower()
    if "<!doctype" in low or "<!entity" in low:
        raise ValueError("refusing XML DTD/ENTITY declaration (CWE-611)")
    root = ET.fromstring(src)
    syms: list[dict[str, Any]] = []
    seen: set[str] = set()
    for elem in root.iter("member"):
        raw_name = elem.attrib.get("name", "")
        if len(raw_name) < 3 or raw_name[1] != ":":
            continue
        kind_code, full = raw_name[0], raw_name[2:]
        short = full.split("(")[0].strip()
        if not short or short in seen:
            continue
        seen.add(short)
        kind_map = {"M": "fn", "T": "type", "P": "property", "F": "field", "E": "event"}
        syms.append({"name": short, "kind": kind_map.get(kind_code, "export"), "typed": True})
    return syms


def _extract_wit_file(src: str) -> list[dict[str, Any]]:
    syms: list[dict[str, Any]] = []
    seen: set[str] = set()
    for kind, name in WIT_ITEM_RE.findall(src):
        if name not in seen:
            seen.add(name)
            syms.append({"name": name, "kind": kind, "typed": True})
    for name in WIT_FUNC_RE.findall(src):
        if name not in seen:
            seen.add(name)
            syms.append({"name": name, "kind": "fn", "typed": True})
    return syms


def _should_read(ecosystem: str, path: Path) -> bool:
    suffix = path.suffix.lower()
    name_lower = path.name.lower()
    if name_lower == "readme.md":
        return True
    if ecosystem == "npm":
        return name_lower.endswith(".d.ts") or suffix in (".js", ".mjs", ".cjs", ".ts")
    if ecosystem == "pypi":
        return suffix in (".pyi", ".py")
    if ecosystem == "crates":
        return suffix == ".rs"
    if ecosystem == "go":
        return suffix == ".go" and not name_lower.endswith("_test.go")
    if ecosystem == "c_abi":
        return suffix in (".h", ".hpp", ".hh")
    if ecosystem == "nuget":
        return suffix == ".xml"
    if ecosystem == "wit":
        return suffix == ".wit"
    return False


def extract_foreign_surface_static(
    ecosystem: str,
    package: str,
    version: str,
    pkg_dir: Path,
) -> dict[str, Any]:
    """Build a validated `bloodv2.foreign-surface.v1` descriptor without running any code."""
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        raise ValueError(f"static extractor supports {SUPPORTED_ECOSYSTEMS}, got {ecosystem!r}")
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
        if path.is_dir() or path.is_symlink() or not _should_read(ecosystem, path):
            continue
        text = _safe_read_text(root, path)
        seen_files += 1
        hasher.update(path.name.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(text.encode("utf-8"))
        if POISON_CANARY_RE.search(text):
            poison_hits += 1
        if path.name.lower() == "readme.md":
            continue
        suffix = path.suffix.lower()
        if ecosystem == "npm":
            is_dts = path.name.lower().endswith(".d.ts")
            (typed_syms if is_dts else inferred_syms).extend(_extract_js_file(text, is_dts=is_dts))
        elif ecosystem == "pypi":
            is_pyi = suffix == ".pyi"
            (typed_syms if is_pyi else inferred_syms).extend(_extract_python_file(text, is_stub=is_pyi))
        elif ecosystem == "crates":
            inferred_syms.extend(_extract_rust_file(text))
        elif ecosystem == "go":
            inferred_syms.extend(_extract_go_file(text))
        elif ecosystem == "c_abi":
            inferred_syms.extend(_extract_c_header(text))
        elif ecosystem == "nuget":
            typed_syms.extend(_extract_dotnet_xml(text))
        elif ecosystem == "wit":
            typed_syms.extend(_extract_wit_file(text))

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
