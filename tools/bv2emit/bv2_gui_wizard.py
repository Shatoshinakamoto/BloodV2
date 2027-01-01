#!/usr/bin/env python3
"""NXH-CON-08: Read-only JSON GUI wizard descriptor (`<1s`, 0 file writes, honest badge).

Uses `workspace_setup.detect_workspace()` (inheriting #14329 Windows bare drive-prefix
safety and #14391 `os.lstat` symlink refusal) to emit a compact JSON descriptor for GUI
pickers (`CCR-3`): detected stacks, license posture, Tier-0 commands, and an explicit
`verification-handoff.json`-compatible `"sandbox_verified_only"` honesty badge.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import workspace_setup  # noqa: E402

MAX_LICENSE_READ_BYTES = 4096
SLA_BUDGET_MS = 1000.0
LICENSE_FILENAMES = ("LICENSE", "LICENCE", "COPYING", "LICENSE-MIT", "LICENSE-APACHE", "LICENSE.md", "LICENSE.txt")


def _classify_license(root: Path) -> dict[str, Any]:
    found_file: str | None = None
    sample = ""
    try:
        with os.scandir(root) as it:
            candidates = sorted(
                (ent.name, ent.path)
                for ent in it
                if ent.name in LICENSE_FILENAMES
                or ent.name.upper().startswith(("LICENSE-", "LICENSE.", "LICENCE-", "LICENCE.", "COPYING-", "COPYING."))
            )
    except OSError:
        candidates = []

    for name, fpath in candidates:
        try:
            if workspace_setup.is_symlink_or_reparse(fpath):
                continue
            with open(fpath, "rb") as fh:
                raw = fh.read(MAX_LICENSE_READ_BYTES)
            found_file = name
            sample = raw.decode("utf-8", errors="ignore").lower()
            break
        except OSError:
            continue

    if not found_file:
        return {
            "status": "missing",
            "spdx_guess": "UNKNOWN",
            "license_file": None,
            "copyleft_boundary_warning": False,
        }
    if "affero general public license" in sample or "agpl-3" in sample:
        spdx, warn = "AGPL-3.0", True
    elif "gnu general public license" in sample or "gpl-3" in sample or "gpl-2" in sample:
        spdx, warn = "GPL", True
    elif "apache license" in sample and "version 2.0" in sample:
        spdx, warn = "Apache-2.0", False
    elif "mit license" in sample or "permission is hereby granted, free of charge" in sample:
        spdx, warn = "MIT", False
    elif "mozilla public license" in sample:
        spdx, warn = "MPL-2.0", False
    elif "bsd" in sample and "redistribution and use" in sample:
        spdx, warn = "BSD", False
    else:
        spdx, warn = "CUSTOM_OR_UNKNOWN", False
    return {
        "status": "detected",
        "spdx_guess": spdx,
        "license_file": found_file,
        "copyleft_boundary_warning": warn,
    }


def build_gui_wizard_descriptor(repo_dir: str | Path, *, target_os: str | None = None) -> dict[str, Any]:
    """Generate a `<1s` read-only JSON GUI wizard descriptor with zero file writes."""
    t0 = time.perf_counter()
    raw_path = Path(workspace_setup.normalize_drive_root(repo_dir))
    workspace_setup.refuse_if_symlink(raw_path, "repo_dir")
    ws = workspace_setup.detect_workspace(raw_path, target_os=target_os)
    root = raw_path.resolve()
    lic = _classify_license(root)
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "schema": "bloodv2.gui-wizard.v1",
        "repo_name": ws["project_name"],
        "read_only": True,
        "files_written": 0,
        "auto_execute_allowed": False,
        "duration_ms": duration_ms,
        "within_sla_1s": duration_ms < SLA_BUDGET_MS,
        "detected_stacks": {
            "primary_ecosystems": ws["primary_ecosystems"],
            "contrib_ecosystems": ws["contrib_ecosystems"],
            "config_formats": ws["config_formats"],
            "extension_counts": ws["extension_counts"],
            "files_scanned": ws["files_scanned"],
            "scan_truncated": ws["scan_truncated"],
        },
        "license_posture": lic,
        "tier0_commands": ws["tier0_inner_checks"],
        "tier2_release_commands": ws["tier2_release_checks"],
        "pickers": {
            "target_lang": ["c", "cpp", "rust", "go", "python", "ts", "csharp", "java"],
            "overflow_mode": ["checked_trap", "saturating", "wrapping_twos_complement"],
            "verification_mode": ["sandbox_verified_only", "dual_compiler_host"],
        },
        "verification_handoff": {
            "file": "verification-handoff.json",
            "schema": "bloodv2.verification-handoff.v1",
            "status": "sandbox_verified_only",
            "honesty_badge": "sandbox_verified_only",
            "dual_compiler_rule": "MUST run real target compilers before release or production claims.",
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only BloodV2 GUI wizard descriptor (<1s, 0 writes)")
    ap.add_argument("repo_dir", type=str)
    ap.add_argument("--os", dest="target_os", default=None)
    ap.add_argument("--compact", action="store_true")
    args = ap.parse_args(argv)
    desc = build_gui_wizard_descriptor(args.repo_dir, target_os=args.target_os)
    if args.compact:
        print(json.dumps(desc, separators=(",", ":"), sort_keys=True))
    else:
        print(json.dumps(desc, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
