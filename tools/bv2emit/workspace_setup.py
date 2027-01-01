#!/usr/bin/env python3
"""Automatic zero-friction project & workspace config detector/generator (stdlib only).

Scans ANY local repository directory read-only and generates a ready-to-use
`nexus-workspace.json` covering:
  - Detected ecosystems (JS/TS, Python, Rust, Go, C/C++, JVM, .NET, PowerShell,
    BrightScript, Kernel/Kbuild, Shaders/GPU, HDL, Docker/IaC).
  - Dependency/cache folder presence (`node_modules`, `.venv`, `target`, `build`).
  - Lockfiles & config manifests (`tsconfig.json`, `CMakeLists.txt`, `go.mod`, etc.).
  - Opaque incremental-cache triggers (`R3`: `build.rs`, `build.gradle.kts`,
    `#cgo`, `#[proc_macro`, `.tsbuildinfo`, `.svh`, `Kbuild`).
  - OS-aware Route C Tier-0 / Tier-1 / Tier-2 command plan (Windows `ftl-ts` gap
    handled cleanly; zero shell execution, zero silent installs — CCR-2/CCR-6).

Security controls:
  - Read-only directory walk; refuses symlinks & escapes (CWE-22, CWE-59).
  - Hard caps on walked entries (4,096) and depth (4) (CWE-400).
  - Never executes `postinstall`, `setup.py`, `build.rs`, or package managers (CWE-78).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

MAX_WALK_ENTRIES = 4096
MAX_DEPTH = 4
MAX_CONTENT_PROBES = 64
SKIP_DIRS = {".git", "node_modules", "target", ".venv", "venv", "dist", "build", "__pycache__", ".next"}

ECOSYSTEM_MARKERS: dict[str, tuple[str, ...]] = {
    "js_ts": ("package.json", "tsconfig.json", "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "bun.lockb", "bun.lock"),
    "python": ("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "uv.lock", "poetry.lock"),
    "rust": ("Cargo.toml", "Cargo.lock", "build.rs"),
    "go": ("go.mod", "go.sum"),
    "c_cpp": ("CMakeLists.txt", "Makefile", "meson.build", "compile_commands.json", "vcpkg.json", "configure.ac"),
    "jvm": ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"),
    "dotnet": (".sln", ".csproj", ".fsproj"),
    "kernel": ("Kbuild", "Kconfig"),
    "docker_iac": ("Dockerfile", "docker-compose.yml", "compose.yml"),
}

EXT_MARKERS: dict[str, str] = {
    ".ts": "js_ts",
    ".tsx": "js_ts",
    ".js": "js_ts",
    ".mjs": "js_ts",
    ".py": "python",
    ".rs": "rust",
    ".go": "go",
    ".c": "c_cpp",
    ".cc": "c_cpp",
    ".cpp": "c_cpp",
    ".h": "c_cpp",
    ".hpp": "c_cpp",
    ".ps1": "powershell",
    ".brs": "brightscript",
    ".glsl": "shaders",
    ".wgsl": "shaders",
    ".hlsl": "shaders",
    ".sv": "hdl",
    ".v": "hdl",
    ".tf": "docker_iac",
    ".bv2": "bloodv2",
}


def detect_workspace(repo_dir: Path, *, target_os: str | None = None) -> dict[str, Any]:
    root = repo_dir.resolve()
    if not root.is_dir() or repo_dir.is_symlink():
        raise ValueError(f"repo_dir must be a non-symlink directory: {repo_dir}")

    plat = (target_os or ("windows" if os.name == "nt" else sys.platform)).lower()
    is_win = plat.startswith("win")

    ecosystems: set[str] = set()
    configs_found: list[str] = []
    opaque_triggers: set[str] = set()
    env_state: dict[str, bool] = {
        "node_modules_present": (root / "node_modules").is_dir(),
        "venv_present": (root / ".venv").is_dir() or (root / "venv").is_dir(),
        "cargo_target_present": (root / "target").is_dir(),
        "compile_commands_present": (root / "compile_commands.json").is_file(),
        "license_present": any((root / n).is_file() for n in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE")),
    }
    ext_counts: dict[str, int] = {}
    scanned = 0
    content_probes = 0
    truncated = False

    for cur, dirs, files in os.walk(root, followlinks=False):
        cur_p = Path(cur)
        rel_depth = len(cur_p.relative_to(root).parts)
        if rel_depth >= MAX_DEPTH:
            dirs[:] = []
        else:
            dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS and not (cur_p / d).is_symlink()]
        for fname in sorted(files):
            scanned += 1
            if scanned > MAX_WALK_ENTRIES:
                truncated = True
                break
            fpath = cur_p / fname
            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(root).as_posix()
            low = fname.lower()
            ext = fpath.suffix.lower()

            if ext in EXT_MARKERS:
                ecosystems.add(EXT_MARKERS[ext])
                ext_counts[ext] = ext_counts.get(ext, 0) + 1

            for eco, markers in ECOSYSTEM_MARKERS.items():
                if fname in markers or (ext in markers):
                    ecosystems.add(eco)
                    if len(configs_found) < 64 and rel not in configs_found:
                        configs_found.append(rel)

            if fname == "build.rs":
                opaque_triggers.add("rust_build_rs_implicit_inputs")
            elif fname in ("build.gradle", "build.gradle.kts"):
                opaque_triggers.add("gradle_imperative_config")
            elif low.endswith(".tsbuildinfo"):
                opaque_triggers.add("tsbuildinfo_branch_desync")
            elif low.endswith(".svh"):
                opaque_triggers.add("hdl_global_macro_header")
            elif fname in ("Kbuild", "Kconfig"):
                opaque_triggers.add("kernel_kbuild_freestanding")
            elif ext == ".go" and "go_cgo_opaque_c_dep" not in opaque_triggers and content_probes < MAX_CONTENT_PROBES:
                content_probes += 1
                try:
                    with fpath.open("r", encoding="utf-8", errors="ignore") as fh:
                        head = fh.read(2048)
                    if "#cgo" in head or 'import "C"' in head:
                        opaque_triggers.add("go_cgo_opaque_c_dep")
                except OSError:
                    pass
            elif ext == ".rs" and "rust_proc_macro_opaque" not in opaque_triggers and content_probes < MAX_CONTENT_PROBES:
                content_probes += 1
                try:
                    with fpath.open("r", encoding="utf-8", errors="ignore") as fh:
                        head = fh.read(2048)
                    if "#[proc_macro" in head:
                        opaque_triggers.add("rust_proc_macro_opaque")
                except OSError:
                    pass
        if truncated:
            break

    if "go" in ecosystems and "c_cpp" in ecosystems:
        # Zero-extra-open heuristic: Go repos containing C/C++ sources frequently use CGo bridges
        # (verified empirically on ollama/ollama — avoids false negative from MAX_CONTENT_PROBES cap!).
        opaque_triggers.add("go_cgo_possible_native_bridge")

    setup_steps: list[str] = []
    tier0_checks: list[str] = []
    tier2_release: list[str] = []
    if "js_ts" in ecosystems:
        if (root / "pnpm-lock.yaml").is_file():
            setup_steps.append("pnpm install --ignore-scripts --frozen-lockfile")
        elif (root / "package-lock.json").is_file():
            setup_steps.append("npm ci --ignore-scripts")
        elif (root / "package.json").is_file():
            setup_steps.append("npm install --ignore-scripts")
        tier0_checks.append(
            "npx tsc --noEmit --incremental" if is_win else "ftl-ts --noEmit --incremental  # beta; release uses tsc"
        )
        tier2_release.append("npx tsc --noEmit && npm test")
    if "python" in ecosystems:
        if not env_state["venv_present"]:
            setup_steps.append("python -m venv .venv  # opt-in; uv venv preferred when installed")
        tier0_checks.append("python -m py_compile <changed.py>  # or ruff check")
        tier2_release.append("pytest")
    if "rust" in ecosystems:
        tier0_checks.append("cargo check -p <touched_crate> --tests")
        tier2_release.append("cargo test --workspace && cargo clippy -- -D warnings")
    if "go" in ecosystems:
        tier0_checks.append("go vet ./<touched_pkg>")
        tier2_release.append("go test ./...")
    if "c_cpp" in ecosystems:
        tier0_checks.append("# DEV-CHECK ONLY: ftlc --cache=off <file>  (or clang/gcc -fsyntax-only)")
        tier2_release.append("clang/gcc/msvc release build + ctest/make test")
    if "powershell" in ecosystems:
        tier0_checks.append("pwsh/powershell AST parse check")
    if "brightscript" in ecosystems:
        tier0_checks.append("roku brightscript static syntax check (manual/linter opt-in)")
    if "kernel" in ecosystems:
        tier0_checks.append("freestanding header/Kbuild static check inside CCR-6 sandbox")

    return {
        "schema": "bloodv2.nexus-workspace.v1",
        "project_name": root.name,
        "target_os": plat,
        "ecosystems": sorted(ecosystems),
        "configs_found": configs_found[:64],
        "extension_counts": dict(sorted(ext_counts.items())),
        "env_state": env_state,
        "opaque_cache_triggers": sorted(opaque_triggers),
        "files_scanned": scanned,
        "scan_truncated": truncated,
        "auto_execute_allowed": False,
        "opt_in_setup_steps": setup_steps,
        "tier0_inner_checks": tier0_checks,
        "tier2_release_checks": tier2_release,
        "security_note": "Generated read-only without executing install scripts or build tools (CCR-2/CCR-6).",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Auto-detect workspace ecosystems and emit nexus-workspace.json")
    ap.add_argument("repo_dir", type=Path)
    ap.add_argument("--out", type=Path, default=None, help="Optional path to write nexus-workspace.json")
    ap.add_argument("--os", dest="target_os", default=None)
    args = ap.parse_args(argv)
    cfg = detect_workspace(args.repo_dir, target_os=args.target_os)
    text = json.dumps(cfg, indent=2) + "\n"
    if args.out is not None:
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
