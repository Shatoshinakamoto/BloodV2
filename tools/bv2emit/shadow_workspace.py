#!/usr/bin/env python3
"""BloodV2 Dedicated Conversion Workspace Manager (`shadow-workspace`).

Lets developers & LLMs keep a dedicated `.bv2` conversion folder space alongside
any existing project — iterating rapidly in BloodV2 with built-in debugging and
auto-auditing (`bv2_debug.py`), then exporting stamped release-ready files back
into the original project's language and directory structure without disrupting
public releases!

Layout of `<workspace_dir>/`:
  bv2.workspace.json       — manifest (source repo, commit, target lang, hashes, export map)
  src_bv2/*.bv2            — LLM-editable BloodV2 source modules
  generated/*              — emitted native code with `@generated sha256:<ir-hash>` stamps
  exports/*                — release-ready staged tree mirroring original repo layout
  exports/release-diff.patch — unified diff before touching source repo
  config/*                 — zero-execution `workspace_setup.py` v3 starter bundle
  traces/audit.jsonl       — append-only structured debug/audit history

Security controls:
  - Never modifies `source_repo` unless `--apply-to-source` is explicitly passed.
  - Refuses symlinks & path escapes outside workspace/source roots (CWE-22, CWE-59).
  - Refuses silent overwrite if an exported target file was hand-edited (drift guard, `R4`).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import adapter_stamp  # noqa: E402
import bv2_debug  # noqa: E402
import bv2emit  # noqa: E402
import bv2parse  # noqa: E402
import workspace_setup  # noqa: E402

MANIFEST_NAME = "bv2.workspace.json"
DEFAULT_STARTER_BV2 = """\
module nexus_guard;
#[profile(hosted)]
fn remaining_budget(cap: i64, used: i64) -> i64 needs [] fails [] requires(used >= 0) requires(cap >= used) { cap - used }
entry remaining_budget(100, 58);
"""
LANG_EXT = {
    "c": "c", "c_freestanding": "c", "cpp": "cpp", "cpp17": "cpp", "cpp23": "cpp",
    "rust": "rs", "rust_nostd": "rs", "go": "go", "ts": "ts", "python": "py",
    "java": "java", "csharp": "cs", "sql": "sql", "powershell": "ps1", "sh": "sh",
    "awk": "awk", "glsl": "comp", "llvm_ir": "ll", "x86_64_asm": "s",
    "riscv64_asm": "s", "arm64_asm": "s", "zig": "zig", "wgsl": "wgsl", "wat": "wat",
    "ocaml": "ml", "haskell": "hs", "elixir": "ex", "fortran90": "f90",
    "cobol_comp3": "cob", "gdscript": "gd", "ue5_cpp": "hpp",
    "blueprint_ir_u39": "blueprint.json", "systemverilog": "sv", "verilog": "v", "vhdl": "vhd",
    "pascal": "pas", "ada": "adb", "kotlin": "kt", "scala": "scala", "groovy": "groovy",
    "fsharp": "fs", "swift": "swift", "dart": "dart", "objc": "m", "ruby": "rb",
    "php": "php", "perl": "pl", "lua": "lua", "r_lang": "R", "julia": "jl",
    "erlang": "erl", "gleam": "gleam", "clojure": "clj", "scheme": "scm",
    "common_lisp": "lisp", "racket": "rkt", "prolog": "pl", "nim": "nim",
    "crystal": "cr", "dlang": "d", "odin": "odin", "vlang": "v", "forth": "fth",
    "solidity": "sol", "hlsl": "hlsl", "openscad": "scad", "brightscript": "brs",
}
COMMENT_PREFIX = bv2_debug.COMMENT_PREFIX


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_head(repo: Path) -> str:
    """Read short 12-char commit SHA directly from .git/HEAD (zero subprocesses)."""
    git_dir = repo / ".git"
    if git_dir.is_dir():
        head_file = git_dir / "HEAD"
        if head_file.is_file():
            try:
                head = head_file.read_text(encoding="utf-8", errors="ignore").strip()
                if head.startswith("ref:"):
                    ref = head[4:].strip()
                    ref_path = git_dir / ref
                    if ref_path.is_file():
                        sha = ref_path.read_text(encoding="utf-8", errors="ignore").strip()
                        if len(sha) >= 12:
                            return sha[:12]
                    packed = git_dir / "packed-refs"
                    if packed.is_file():
                        for raw in packed.read_text(encoding="utf-8", errors="ignore").splitlines():
                            if raw.startswith(("#", "^")):
                                continue
                            parts = raw.split()
                            if len(parts) == 2 and parts[1] == ref and len(parts[0]) >= 12:
                                return parts[0][:12]
                elif len(head) >= 12:
                    return head[:12]
            except OSError:
                pass
    p = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True, check=False, timeout=10)
    return p.stdout.strip() if p.returncode == 0 else "non_git"


def _safe_child(root: Path, rel: str) -> Path:
    workspace_setup.check_manifest_rel_path(rel, "relative path")
    if len(rel) >= 2 and rel[0].isalpha() and rel[1] == ":":
        raise ValueError(f"unsafe drive-qualified relative path: {rel!r} (CWE-22)")
    norm_root = Path(workspace_setup.normalize_drive_root(root))
    workspace_setup.refuse_if_symlink(norm_root, "root")
    resolved_root = norm_root.resolve()
    joined = workspace_setup.safe_join_path(resolved_root, rel)
    # Refuse symlinks/reparse points on every intermediate and leaf component (#14391, CWE-59).
    cur = resolved_root
    for part in joined.relative_to(resolved_root).parts:
        cur = cur / part
        workspace_setup.refuse_if_symlink(cur, rel)
    cand = joined.resolve()
    if not cand.is_relative_to(resolved_root):
        raise ValueError(f"path escapes root: {rel!r} (CWE-22)")
    return cand


AUTO_LANG_PRIORITY: tuple[tuple[str, str], ...] = (
    ("kernel", "c_freestanding"),
    ("gdscript", "gdscript"),
    ("vhdl", "vhdl"),
    ("hdl", "systemverilog"),
    ("fortran", "fortran90"),
    ("cobol", "cobol_comp3"),
    ("ada_spark", "ada"),
    ("pascal", "pascal"),
    ("rust", "rust"),
    ("go", "go"),
    ("js_ts", "ts"),
    ("python", "python"),
    ("c_cpp", "c"),
    ("jvm", "java"),
    ("kotlin", "kotlin"),
    ("scala", "scala"),
    ("groovy", "groovy"),
    ("fsharp", "fsharp"),
    ("dotnet", "csharp"),
    ("swift", "swift"),
    ("dart", "dart"),
    ("objc", "objc"),
    ("zig", "zig"),
    ("nim", "nim"),
    ("crystal", "crystal"),
    ("dlang", "dlang"),
    ("odin", "odin"),
    ("vlang", "vlang"),
    ("ruby", "ruby"),
    ("php", "php"),
    ("perl", "perl"),
    ("lua", "lua"),
    ("luau", "lua"),
    ("r_lang", "r_lang"),
    ("julia", "julia"),
    ("elixir", "elixir"),
    ("erlang", "erlang"),
    ("gleam", "gleam"),
    ("haskell", "haskell"),
    ("ocaml", "ocaml"),
    ("clojure", "clojure"),
    ("scheme", "scheme"),
    ("common_lisp", "common_lisp"),
    ("racket", "racket"),
    ("prolog", "prolog"),
    ("forth", "forth"),
    ("solidity", "solidity"),
    ("hlsl", "hlsl"),
    ("openscad", "openscad"),
    ("brightscript", "brightscript"),
    ("powershell", "powershell"),
    ("shell", "sh"),
    ("awk", "awk"),
    ("sql", "sql"),
    ("shaders", "glsl"),
    ("wgsl", "wgsl"),
    ("wasm_wat", "wat"),
    ("llvm_ir", "llvm_ir"),
    ("asm", "x86_64_asm"),
)

_REPO_PREFIX_LANG_HINTS: tuple[tuple[str, str], ...] = (
    ("gd-", "gdscript"), ("vhdl-", "vhdl"), ("hdl-", "systemverilog"),
    ("f90-", "fortran90"), ("cob-", "cobol_comp3"), ("ada-", "ada"),
    ("pas-", "pascal"), ("emb-", "c_freestanding"), ("asm-", "x86_64_asm"),
    ("zig-", "zig"), ("wasm-", "wat"), ("gpu-", "glsl"), ("cad-", "openscad"),
    ("ue5-", "ue5_cpp"), ("rs-", "rust"), ("go-", "go"), ("py-", "python"),
    ("ts-", "ts"), ("js-", "ts"), ("cs-", "csharp"), ("fs-", "fsharp"),
    ("java-", "java"), ("kt-", "kotlin"), ("scala-", "scala"), ("groovy-", "groovy"),
    ("swift-", "swift"), ("dart-", "dart"), ("objc-", "objc"), ("rb-", "ruby"),
    ("php-", "php"), ("pl-", "perl"), ("lua-", "lua"), ("luau-", "lua"),
    ("r-", "r_lang"), ("jl-", "julia"), ("ex-", "elixir"), ("erl-", "erlang"),
    ("gleam-", "gleam"), ("hs-", "haskell"), ("ml-", "ocaml"), ("clj-", "clojure"),
    ("scm-", "scheme"), ("lisp-", "common_lisp"), ("rkt-", "racket"), ("pro-", "prolog"),
    ("nim-", "nim"), ("cr-", "crystal"), ("d-", "dlang"), ("odin-", "odin"),
    ("v-", "vlang"), ("fth-", "forth"), ("sol-", "solidity"), ("brs-", "brightscript"),
    ("ps-", "powershell"), ("sh-", "sh"), ("awk-", "awk"), ("sql-", "sql"),
    ("cpp-", "cpp"), ("c-", "c"),
)


def infer_target_lang(detected: dict[str, Any]) -> str:
    """Auto-select a `bv2emit` / Track B2-F / industry target from `workspace_setup.detect_workspace` output."""
    pname = str(detected.get("project_name", "")).lower()
    for pfx, lang in _REPO_PREFIX_LANG_HINTS:
        if pname.startswith(pfx):
            return lang
    primary = set(detected.get("primary_ecosystems", []))
    ext_counts = detected.get("extension_counts", {})
    if "c_cpp" in primary and any(ext_counts.get(e, 0) > 0 for e in (".cpp", ".cc", ".cxx", ".hpp")):
        if "kernel" not in primary and "rust" not in primary and "go" not in primary:
            return "cpp"
    for eco, lang in AUTO_LANG_PRIORITY:
        if eco in primary:
            return lang
    # Fallback companion target for config/IaC/markdown/formal-spec-only repos
    if detected.get("ecosystems"):
        return "blueprint_ir_u39"
    return "blueprint_ir_u39"


def init_workspace(source_repo: Path, workspace_dir: Path, *, target_lang: str = "auto", target_os: str | None = None) -> dict[str, Any]:
    """Create a dedicated non-destructive conversion workspace mirroring `source_repo`."""
    src_norm = Path(workspace_setup.normalize_drive_root(source_repo))
    ws_norm = Path(workspace_setup.normalize_drive_root(workspace_dir))
    workspace_setup.refuse_if_symlink(src_norm, "source_repo")
    workspace_setup.refuse_if_symlink(ws_norm, "workspace_dir")
    src = src_norm.resolve()
    if not src.is_dir():
        raise ValueError("source_repo must be a non-symlink directory")

    detected = workspace_setup.detect_workspace(src, target_os=target_os)
    resolved_lang = infer_target_lang(detected) if target_lang == "auto" else target_lang
    if resolved_lang not in bv2emit.get_all_langs():
        raise ValueError(f"unsupported target_lang: {resolved_lang!r}")

    ws_root = ws_norm.resolve()
    for sub in ("src_bv2", "generated", "exports", "config", "traces"):
        (ws_root / sub).mkdir(parents=True, exist_ok=True)

    bundle_files = workspace_setup.emit_starter_bundle(detected, ws_root / "config")

    starter_name = "nexus_guard.bv2"
    starter_path = ws_root / "src_bv2" / starter_name
    if not starter_path.exists():
        starter_path.write_text(DEFAULT_STARTER_BV2, encoding="utf-8", newline="\n")

    ext = LANG_EXT[resolved_lang]
    manifest = {
        "schema": "bloodv2.shadow-workspace.v1",
        "source_repo": str(src),
        "source_commit": _git_head(src),
        "target_lang": resolved_lang,
        "target_lang_auto_inferred": target_lang == "auto",
        "primary_ecosystems": detected["primary_ecosystems"],
        "config_bundle_files": bundle_files,
        "opaque_cache_triggers": detected["opaque_cache_triggers"],
        "export_map": {starter_name: f"nexus_generated/nexus_guard.{ext}"},
        "last_export_sha256": {},
    }
    (ws_root / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def _load_manifest(ws_root: Path) -> dict[str, Any]:
    mpath = ws_root / MANIFEST_NAME
    if not mpath.is_file():
        raise ValueError(f"missing {MANIFEST_NAME} in {ws_root}")
    doc = json.loads(mpath.read_text(encoding="utf-8"))
    if doc.get("schema") != "bloodv2.shadow-workspace.v1":
        raise ValueError("invalid shadow-workspace schema")
    return doc


def check_status(workspace_dir: Path) -> dict[str, Any]:
    """Check source-repo commit drift & hand-edit drift on exported native files."""
    ws_root = workspace_dir.resolve()
    manifest = _load_manifest(ws_root)
    src = Path(manifest["source_repo"])
    cur_head = _git_head(src) if src.is_dir() else "missing"
    drifted_exports: list[str] = []
    for rel_out, recorded_sha in manifest.get("last_export_sha256", {}).items():
        if not src.is_dir():
            continue
        target = _safe_child(src, rel_out)
        if target.is_file() and _sha256_bytes(target.read_bytes()) != recorded_sha:
            drifted_exports.append(rel_out)
    return {
        "ok": cur_head == manifest["source_commit"] and not drifted_exports,
        "source_commit_pinned": manifest["source_commit"],
        "source_commit_current": cur_head,
        "source_repo_moved": cur_head != manifest["source_commit"],
        "hand_edited_exports": drifted_exports,
        "target_lang": manifest["target_lang"],
        "bv2_modules": sorted(manifest["export_map"].keys()),
    }


_ASCII_FOLD_TABLE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def host_path_case_folds() -> bool:
    """Return True on hosts whose default filesystem folds ASCII path case (#15047)."""
    return os.name == "nt" or sys.platform == "darwin"


def _normalize_rel_key(rel: str, *, case_fold: bool) -> str:
    segs = [s for s in rel.replace("\\", "/").split("/") if s and s != "."]
    norm = "/".join(segs)
    return norm.translate(_ASCII_FOLD_TABLE) if case_fold else norm


def check_export_collisions(export_map: dict[str, str], *, case_fold: bool | None = None) -> None:
    """Reject duplicate or ASCII case-folded output collisions across `exports/` and `generated/` (#15047)."""
    fold = host_path_case_folds() if case_fold is None else case_fold
    seen_exports: dict[str, str] = {}
    seen_generated: dict[str, str] = {}
    for bv2_rel, out_rel in sorted(export_map.items()):
        workspace_setup.check_manifest_rel_path(bv2_rel, "export source path")
        workspace_setup.check_manifest_rel_path(out_rel, "export target path")
        exp_key = _normalize_rel_key(out_rel, case_fold=fold)
        if not exp_key:
            raise ValueError(f"empty normalized export target path for {bv2_rel!r}: {out_rel!r} (CWE-22)")
        if exp_key in seen_exports:
            raise ValueError(
                f"export target collision: {bv2_rel!r} -> {out_rel!r} collides with {seen_exports[exp_key]!r} (#15047)"
            )
        seen_exports[exp_key] = bv2_rel
        gen_name = exp_key.rsplit("/", 1)[-1]
        if gen_name in seen_generated:
            raise ValueError(
                f"generated basename collision: {bv2_rel!r} -> {out_rel!r} collides with {seen_generated[gen_name]!r} (#15047)"
            )
        seen_generated[gen_name] = bv2_rel


def build_and_export(workspace_dir: Path, *, apply_to_source: bool = False, run_native_audit: bool = True) -> dict[str, Any]:
    """Audit `.bv2` modules, emit `@generated` native outputs, stage release diff, and optionally apply."""
    ws_root = workspace_dir.resolve()
    manifest = _load_manifest(ws_root)
    check_export_collisions(manifest["export_map"])
    target_lang = manifest["target_lang"]
    src_repo = Path(manifest["source_repo"])
    prefix = COMMENT_PREFIX[target_lang]
    t0 = time.perf_counter()

    diffs: list[str] = []
    audits: list[dict[str, Any]] = []
    staged: list[dict[str, Any]] = []
    applied: list[str] = []
    new_hashes: dict[str, str] = dict(manifest.get("last_export_sha256", {}))

    for bv2_rel, out_rel in sorted(manifest["export_map"].items()):
        bv2_path = _safe_child(ws_root / "src_bv2", bv2_rel)
        bv2_text = bv2_path.read_text(encoding="utf-8")
        audit = bv2_debug.auto_audit(bv2_text, target_langs=[target_lang], run_native=run_native_audit)
        audits.append({"module": bv2_rel, "verdict": audit["verdict"], "cases_run": audit["cases_run"], "security_findings": audit["security_findings"]})
        if audit["verdict"] != "pass":
            raise ValueError(f"auto-audit failed for {bv2_rel}: {audit}")

        ir_doc = bv2parse.parse_bv2(bv2_text)
        emitted = bv2emit.emit_any(ir_doc, target_lang)
        if prefix == "/*":
            digest = adapter_stamp.ir_canonical_sha256(ir_doc)
            stamped = f"      * @generated sha256:{digest} — DO NOT EDIT BY HAND (BV2-ENT-19)\n" + emitted
        else:
            stamped = adapter_stamp.stamp_adapter(emitted, ir_doc, comment_prefix=prefix)
        verify = adapter_stamp.verify_adapter_stamp(stamped, ir_doc)
        if not verify["ok"]:
            raise ValueError(f"stamp verification failed for {bv2_rel}")

        gen_path = _safe_child(ws_root / "generated", Path(out_rel).name)
        gen_path.write_text(stamped, encoding="utf-8", newline="\n")
        exp_path = _safe_child(ws_root / "exports", out_rel)
        exp_path.parent.mkdir(parents=True, exist_ok=True)
        exp_path.write_text(stamped, encoding="utf-8", newline="\n")

        orig_target = _safe_child(src_repo, out_rel) if src_repo.is_dir() else None
        old_lines = orig_target.read_text(encoding="utf-8").splitlines() if (orig_target and orig_target.is_file()) else []
        diffs.extend(difflib.unified_diff(old_lines, stamped.splitlines(), fromfile=f"a/{out_rel}", tofile=f"b/{out_rel}", lineterm=""))
        out_sha = _sha256_bytes(stamped.encode("utf-8"))
        staged.append({"bv2": bv2_rel, "export": out_rel, "sha256": out_sha, "ir_sha256": verify["expected"]})

        if apply_to_source:
            if not src_repo.is_dir():
                raise ValueError("source_repo does not exist for --apply-to-source")
            assert orig_target is not None
            prev_sha = manifest.get("last_export_sha256", {}).get(out_rel)
            if orig_target.is_file() and prev_sha and _sha256_bytes(orig_target.read_bytes()) != prev_sha:
                raise ValueError(f"refusing overwrite: {out_rel} was hand-edited in source_repo (R4 drift guard)")
            orig_target.parent.mkdir(parents=True, exist_ok=True)
            orig_target.write_text(stamped, encoding="utf-8", newline="\n")
            new_hashes[out_rel] = out_sha
            applied.append(out_rel)

    patch_path = ws_root / "exports" / "release-diff.patch"
    patch_path.write_text("\n".join(diffs) + ("\n" if diffs else ""), encoding="utf-8", newline="\n")

    if apply_to_source:
        manifest["last_export_sha256"] = new_hashes
        (ws_root / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")

    report = {
        "schema": "bloodv2.shadow-export.v1",
        "ok": True,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "target_lang": target_lang,
        "applied_to_source": apply_to_source,
        "staged": staged,
        "applied": applied,
        "audits": audits,
        "release_diff_patch": str(patch_path),
    }
    with (ws_root / "traces" / "audit.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(report) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BloodV2 dedicated conversion workspace manager")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create a non-destructive dedicated .bv2 conversion workspace")
    p_init.add_argument("source_repo", type=Path)
    p_init.add_argument("workspace_dir", type=Path)
    p_init.add_argument("--lang", default="auto", choices=("auto", *bv2emit.get_all_langs()))

    p_st = sub.add_parser("status", help="Detect source-repo commit drift & hand-edited export drift")
    p_st.add_argument("workspace_dir", type=Path)

    p_ex = sub.add_parser("export", help="Auto-audit, emit stamped release files & release-diff.patch")
    p_ex.add_argument("workspace_dir", type=Path)
    p_ex.add_argument("--apply-to-source", action="store_true")
    p_ex.add_argument("--no-native-audit", action="store_true")

    args = ap.parse_args(argv)
    if args.cmd == "init":
        print(json.dumps(init_workspace(args.source_repo, args.workspace_dir, target_lang=args.lang), indent=2))
    elif args.cmd == "status":
        print(json.dumps(check_status(args.workspace_dir), indent=2))
    else:
        print(json.dumps(build_and_export(args.workspace_dir, apply_to_source=args.apply_to_source, run_native_audit=not args.no_native_audit), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
