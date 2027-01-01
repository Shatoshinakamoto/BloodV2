#!/usr/bin/env python3
"""Route C Phase 5a / BV2-ENT-18: Pure static multi-ecosystem foreign-surface extractor.

Zero static allow-lists, zero subprocesses, zero install-script execution (CCR-6).
Extracts export names, basic arity/signatures, and trust tiers from ANY local unpacked
package directory across 7 ecosystems:
  - `npm`    (`.d.ts` Tier 1 authoritative; `.js`/`.mjs`/`.cjs`/`.ts` Tier 2 inferred)
  - `pypi`   (`.pyi` Tier 1 authoritative; `.py` AST Tier 2 inferred)
  - `crates` (`pub fn`/`struct`/`enum`/`trait`/`type` from `.rs`, Tier 2 inferred)
  - `go`     (exported uppercase `func`/`type` from `.go`, Tier 2 inferred)
  - `c_abi`  (pure-stdlib C/C++ header signature fallback from `.h`/`.hpp`/`.hh`/`.hxx`, Tier 2 inferred; `libclang` not required)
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
C_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "return", "sizeof", "typedef", "using",
    "namespace", "class", "struct", "enum", "union", "delete", "default",
    "static_assert", "decltype", "alignas", "alignof", "operator", "throw",
    "catch", "try", "else", "do", "case", "goto", "new", "extern",
})
C_DECL_QUALIFIERS = frozenset({
    "extern", "static", "inline", "constexpr", "consteval", "virtual",
    "explicit", "friend", "mutable", "register", "thread_local",
})
C_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
C_EXTERN_C_RE = re.compile(r'extern\s+"C"\s*$')
C_NAMESPACE_RE = re.compile(r"^\s*(?:inline\s+)?namespace\b")
C_TYPE_HEADER_RE = re.compile(r"^\s*(?:typedef\s+)?(struct|enum|union|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
C_ANON_TYPEDEF_RE = re.compile(r"^\s*typedef\s+(struct|enum|union)\b")
C_TRAILING_ATTR_RE = re.compile(r"\s*__attribute__\s*\(\([^)]*\)\)\s*$")
C_TRAILING_QUAL_RE = re.compile(r"\s*(?:const|volatile|noexcept|override|final|=\s*0|=\s*delete|=\s*default)\s*$")
C_FN_NAME_PREFIX_RE = re.compile(r"^(.*?)([A-Za-z_][A-Za-z0-9_]*)\s*$")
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


def _strip_c_comments_and_pp(src: str) -> str:
    """Linear-time C/C++ comment & preprocessor directive stripper preserving string literals."""
    out: list[str] = []
    n = len(src)
    i = 0
    at_line_start = True
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if at_line_start and ch in (" ", "\t"):
            out.append(ch)
            i += 1
            continue
        if at_line_start and ch == "#":
            # Skip preprocessor directive including backslash-continued lines.
            while i < n:
                if src[i] == "\\" and i + 1 < n and src[i + 1] == "\n":
                    out.append("\n")
                    i += 2
                elif src[i] == "\\" and i + 2 < n and src[i + 1] == "\r" and src[i + 2] == "\n":
                    out.append("\n")
                    i += 3
                elif src[i] == "\n":
                    out.append("\n")
                    i += 1
                    break
                else:
                    i += 1
            at_line_start = True
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    i += 2
                    break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            else:
                break
            out.append(" ")
            at_line_start = False
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(src[i])
                    i += 1
                elif c == quote:
                    break
            at_line_start = False
            continue
        out.append(ch)
        at_line_start = ch == "\n"
        i += 1
    return "".join(out)


def _split_c_params(param_text: str) -> tuple[list[str], int, bool]:
    """Split a C/C++ parameter list at top-level commas (respecting `<>` and `()`)."""
    raw = " ".join(param_text.split()).strip()
    if not raw or raw == "void":
        return [], 0, False
    parts: list[str] = []
    cur: list[str] = []
    p_depth = 0
    a_depth = 0
    for ch in raw:
        if ch == "(":
            p_depth += 1
        elif ch == ")" and p_depth > 0:
            p_depth -= 1
        elif ch == "<":
            a_depth += 1
        elif ch == ">" and a_depth > 0:
            a_depth -= 1
        if ch == "," and p_depth == 0 and a_depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())

    params: list[str] = []
    variadic = False
    for part in parts:
        # Strip C++ default argument values (`= ...`) for clean signature normalization.
        cleaned = part.split("=", 1)[0].replace("\r", " ").replace("\n", " ").replace("\x00", "").strip()
        if not cleaned:
            continue
        if cleaned == "...":
            variadic = True
            continue
        params.append(cleaned[:128])
    return params, len(params), variadic


def _find_matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _parse_c_fn_signature(header: str, *, in_extern_c: bool) -> dict[str, Any] | None:
    """Parse a C/C++ function declaration/definition header into a structured symbol dict."""
    stmt = " ".join(header.split()).strip()
    if not stmt or stmt.startswith(("typedef ", "using ", "template ", "template<")):
        return None
    if re.search(r'\bextern\s+"C"(?=\s|$)', stmt):
        in_extern_c = True
        stmt = re.sub(r'\bextern\s+"C"(?=\s|$)', " ", stmt)
        stmt = " ".join(stmt.split()).strip()
    open_idx = stmt.find("(")
    if open_idx <= 0:
        return None
    close_idx = _find_matching_paren(stmt, open_idx)
    if close_idx < 0:
        return None

    prefix = stmt[:open_idx].strip()
    param_body = stmt[open_idx + 1 : close_idx]
    suffix = stmt[close_idx + 1 :].strip()
    # Reject control-flow or trailing-assignment expressions; strip harmless C/C++ qualifiers.
    prev = None
    while suffix and suffix != prev:
        prev = suffix
        suffix = C_TRAILING_ATTR_RE.sub("", suffix).strip()
        suffix = C_TRAILING_QUAL_RE.sub("", suffix).strip()
    if suffix:
        return None

    m = C_FN_NAME_PREFIX_RE.match(prefix)
    if not m:
        return None
    raw_ret = m.group(1).strip()
    name = m.group(2)
    if name in C_KEYWORDS or not raw_ret:
        return None
    # Strip storage/linkage specifiers from return type; require a real return type token.
    ret_tokens = [tok for tok in raw_ret.split() if tok not in C_DECL_QUALIFIERS]
    ret_type = " ".join(ret_tokens).replace("\r", " ").replace("\n", " ").replace("\x00", "").strip()[:128]
    if not ret_type or not C_IDENT_RE.search(ret_type):
        return None

    params, arity, variadic = _split_c_params(param_body)
    return {
        "name": name,
        "kind": "fn",
        "typed": False,
        "return_type": ret_type,
        "params": params,
        "arity": arity,
        "variadic": variadic,
        "linkage": "C" if in_extern_c else "C/C++",
    }


def _extract_c_header(src: str) -> list[dict[str, Any]]:
    """Pure-stdlib C/C++ header signature parser fallback (no `libclang` required)."""
    cleaned = _strip_c_comments_and_pp(src)
    syms: list[dict[str, Any]] = []
    seen: set[str] = set()
    # Track enclosing brace context so struct/class fields & inline bodies are not misparsed.
    block_stack: list[tuple[str, str | None]] = []
    buf: list[str] = []
    paren_depth = 0

    def _add(sym: dict[str, Any] | None) -> None:
        if sym and sym["name"] not in C_KEYWORDS and sym["name"] not in seen and len(syms) < MAX_SYMBOLS:
            seen.add(sym["name"])
            syms.append(sym)

    def _in_decl_scope() -> bool:
        return all(kind in ("extern_c", "namespace") for kind, _ in block_stack)

    def _in_extern_c() -> bool:
        return any(kind == "extern_c" for kind, _ in block_stack)

    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch == "(":
            paren_depth += 1
            buf.append(ch)
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
            buf.append(ch)
        elif ch == "{" and paren_depth == 0:
            hdr = "".join(buf).strip()
            buf = []
            if _in_decl_scope():
                if C_EXTERN_C_RE.search(hdr):
                    block_stack.append(("extern_c", None))
                elif C_NAMESPACE_RE.match(hdr):
                    block_stack.append(("namespace", None))
                elif (tm := C_TYPE_HEADER_RE.match(hdr)):
                    _add({"name": tm.group(2), "kind": tm.group(1), "typed": False})
                    block_stack.append(("type", tm.group(1)))
                elif (am := C_ANON_TYPEDEF_RE.match(hdr)):
                    block_stack.append(("anon_typedef", am.group(1)))
                else:
                    # Inline function definition in header.
                    _add(_parse_c_fn_signature(hdr, in_extern_c=_in_extern_c()))
                    block_stack.append(("other", None))
            else:
                block_stack.append(("other", None))
        elif ch == "}" and paren_depth == 0:
            closing = block_stack.pop() if block_stack else None
            if closing and closing[0] == "anon_typedef":
                buf = [f"__anon_typedef_{closing[1]}__ "]
            else:
                buf = []
        elif ch == ";" and paren_depth == 0:
            stmt = "".join(buf).strip()
            buf = []
            if _in_decl_scope() and stmt:
                if stmt.startswith("__anon_typedef_"):
                    m_anon = re.match(r"^__anon_typedef_(struct|enum|union)__\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", stmt)
                    if m_anon:
                        _add({"name": m_anon.group(2), "kind": m_anon.group(1), "typed": False})
                elif (tm := C_TYPE_HEADER_RE.match(stmt)):
                    _add({"name": tm.group(2), "kind": tm.group(1), "typed": False})
                else:
                    _add(_parse_c_fn_signature(stmt, in_extern_c=_in_extern_c()))
        else:
            buf.append(ch)
        i += 1
    return syms


def extract_c_header_signatures(
    header_text: str,
    package: str,
    version: str,
) -> dict[str, Any]:
    """BV2-ENT-18: Pure-stdlib C/C++ header signature parser fallback into `foreign-surface-v1`.

    Reports Tier 2 (`inferred`) with `needs: ["foreign.unverified", "net.none"]` because
    static scanning without `libclang` does not expand preprocessor macros.
    """
    if not isinstance(header_text, str):
        raise ValueError("header_text must be a string")
    raw = header_text.encode("utf-8")
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"header exceeds {MAX_FILE_BYTES} bytes cap")
    syms = _extract_c_header(header_text)
    desc = {
        "schema": "bloodv2.foreign-surface.v1",
        "ecosystem": "c_abi",
        "package": package,
        "version": version,
        "integrity_sha256": hashlib.sha256(raw).hexdigest(),
        "extraction_tier": 2 if syms else 4,
        "trust_tier": "inferred" if syms else "opaque_unverified",
        "host_install_scripts_ran": False,
        "sandboxed": False,
        "opt_in_probe": False,
        "needs": ["foreign.unverified", "net.none"] if syms else ["foreign.unverified"],
        "fails": ["runtime.type_mismatch"],
        "symbols": syms if syms else [{"name": "default", "kind": "opaque", "typed": False}],
    }
    return validate_foreign_surface(desc)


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
        return suffix in (".h", ".hpp", ".hh", ".hxx")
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
