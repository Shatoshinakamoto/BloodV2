#!/usr/bin/env python3
"""BloodV2 Phase 2 Living Edition / Spec-Evolution Drift Checker.

Compiles emitted BV2-IR v1 targets across pinned language editions (C99/C11/C17/C23,
freestanding C, Rust 2021/2024, Rust #![no_std], Java 17/21/25) using real host compilers
with zero shell execution, emitting a deterministic SHA-256 JSON conformance receipt.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from bv2emit import emit
from bv2parse import parse_bv2

DEFAULT_EDITIONS = Path(__file__).resolve().parents[2] / "profiles" / "editions-v1.json"


def _pascal_name(snake: str) -> str:
    return "".join(part.capitalize() for part in snake.split("_"))


def run_drift_matrix(ir_doc: dict[str, Any], editions_doc: dict[str, Any]) -> dict[str, Any]:
    if editions_doc.get("schema") != "bloodv2.editions.v1":
        raise ValueError("schema must be 'bloodv2.editions.v1'")
    results: list[dict[str, Any]] = []
    passed = 0
    skipped = 0
    failed = 0

    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        for tgt in editions_doc["targets"]:
            lang = tgt["lang"]
            compiler_name = tgt["compiler"]
            compiler_path = shutil.which(compiler_name)
            source = emit(ir_doc, lang)
            src_sha = hashlib.sha256(source.encode("utf-8")).hexdigest()
            ext = {
                "c": ".c",
                "c_freestanding": ".c",
                "cpp": ".cpp",
                "rust": ".rs",
                "rust_nostd": ".rs",
                "java": ".java",
            }[lang]
            fname = f"{_pascal_name(ir_doc['module'])}.java" if lang == "java" else f"mod_{lang}{ext}"
            src_path = d / fname
            src_path.write_text(source, encoding="utf-8")

            for ed in tgt["editions"]:
                eid = ed["id"]
                if not compiler_path:
                    skipped += 1
                    results.append({"lang": lang, "edition": eid, "status": "skipped", "reason": f"{compiler_name} not found"})
                    continue
                flags = list(ed["flags"])
                cmd = [compiler_path, *flags, str(src_path)]
                if lang in ("c", "cpp", "rust"):
                    out_bin = d / f"{eid}.exe"
                    cmd.extend(["-o", str(out_bin)])
                elif lang == "c_freestanding":
                    out_obj = d / f"{eid}.o"
                    cmd.extend(["-o", str(out_obj)])
                elif lang == "rust_nostd":
                    out_meta = d / f"lib{eid.replace('-', '_')}.rmeta"
                    cmd.extend(["-o", str(out_meta)])

                proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
                if proc.returncode == 0:
                    passed += 1
                    results.append({
                        "lang": lang,
                        "edition": eid,
                        "compiler": compiler_name,
                        "status": "pass",
                        "source_sha256": src_sha,
                    })
                else:
                    failed += 1
                    err_line = (proc.stderr or proc.stdout).strip().splitlines()[:3]
                    results.append({
                        "lang": lang,
                        "edition": eid,
                        "compiler": compiler_name,
                        "status": "fail",
                        "source_sha256": src_sha,
                        "stderr_head": " | ".join(err_line),
                    })

    return {
        "schema": "bloodv2.drift_receipt.v1",
        "module": ir_doc["module"],
        "passed": passed,
        "skipped": skipped,
        "failed": failed,
        "results": results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="BloodV2 living edition drift checker")
    ap.add_argument("input", type=Path)
    ap.add_argument("--editions", type=Path, default=DEFAULT_EDITIONS)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    doc = parse_bv2(args.input.read_text(encoding="utf-8")) if args.input.suffix == ".bv2" else json.loads(args.input.read_text(encoding="utf-8"))
    editions = json.loads(args.editions.read_text(encoding="utf-8"))
    receipt = run_drift_matrix(doc, editions)
    text = json.dumps(receipt, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0 if receipt["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
