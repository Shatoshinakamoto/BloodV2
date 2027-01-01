#!/usr/bin/env python3
"""Automatic zero-friction project & workspace config detector/generator (stdlib only).

Scans ANY local repository directory read-only and generates a ready-to-use
`nexus-workspace.json` (plus optional `--emit-configs <out_dir>` starter bundle:
`nexus-workspace.json`, `dev-check.ps1`, `dev-check.sh`, and optional
`.nexus-tsconfig-snippet.json`) covering 50+ programming languages, stacks, and
toolchains:
  - Systems/OS: C, C++, Rust, Go, Zig, Nim, Crystal, D, Odin, V, ASM, Kernel/Kbuild
  - Web/App: JS/TS, Electron, Python, Ruby, PHP, Perl, Lua, Luau, BrightScript
  - JVM/.NET/Mobile: Java, Kotlin, Scala, C#, F#, Swift, Dart, Objective-C
  - BEAM/FP/Formal: Elixir, Erlang, Gleam, Haskell, OCaml, Clojure, Lean 4, Coq/Rocq,
    Idris 2, Agda, Common Lisp, Scheme, Racket, Prolog
  - Data/AI/GPU: R, Julia, Fortran, SQL, GraphQL, Protobuf, Solidity, CUDA, GLSL, WGSL, HLSL
  - HDL/Legacy/Stack: SystemVerilog/Verilog, VHDL, Chisel, COBOL, Pascal, Ada/SPARK, Forth
  - Shell/Build/IaC/CAD: PowerShell, Bash/POSIX sh, AWK, Nushell, Nix, HCL/Terraform,
    Docker/Compose, CMake, Meson, Ninja, Bazel/Starlark, WASM/WAT, OpenSCAD, Typst, BloodV2

Security controls:
  - Read-only directory walk; refuses symlinks & escapes (CWE-22, CWE-59).
  - Hard caps on walked entries (4,096), depth (4), and content probes (64) (CWE-400).
  - Never executes `postinstall`, `setup.py`, `build.rs`, or package managers (CWE-78).
  - `--emit-configs` writes pure opt-in config/helper files; never auto-executes (CCR-2/CCR-6).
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
SKIP_DIRS = {
    ".git", "node_modules", "target", ".venv", "venv", "dist", "build",
    "__pycache__", ".next", ".cache", "zig-cache", "zig-out", "_build",
    ".lake", ".stack-work", "obj", "bin",
}

ECOSYSTEM_MARKERS: dict[str, tuple[str, ...]] = {
    "js_ts": ("package.json", "tsconfig.json", "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "bun.lockb", "bun.lock", "deno.json", "deno.jsonc"),
    "python": ("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "uv.lock", "poetry.lock", "Pipfile"),
    "rust": ("Cargo.toml", "Cargo.lock", "build.rs"),
    "go": ("go.mod", "go.sum"),
    "c_cpp": ("CMakeLists.txt", "Makefile", "meson.build", "compile_commands.json", "vcpkg.json", "configure.ac", "conanfile.txt"),
    "cmake": ("CMakeLists.txt", "CMakePresets.json"),
    "meson": ("meson.build", "meson_options.txt"),
    "ninja": ("build.ninja", "configure.py"),
    "bazel": ("WORKSPACE", "WORKSPACE.bazel", "MODULE.bazel", "BUILD", "BUILD.bazel"),
    "jvm": ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "build.sbt", "build.sc"),
    "dotnet": (".sln", ".csproj", ".fsproj", "global.json"),
    "swift": ("Package.swift",),
    "dart": ("pubspec.yaml",),
    "zig": ("build.zig", "build.zig.zon"),
    "nim": (".nimble",),
    "crystal": ("shard.yml",),
    "dlang": ("dub.json", "dub.sdl"),
    "vlang": ("v.mod",),
    "ruby": ("Gemfile", ".gemspec", "Rakefile"),
    "php": ("composer.json",),
    "perl": ("Makefile.PL", "Build.PL", "cpanfile"),
    "r_lang": ("DESCRIPTION", "NAMESPACE"),
    "julia": ("Project.toml", "Manifest.toml"),
    "elixir": ("mix.exs",),
    "erlang": ("rebar.config", "erlang.mk"),
    "gleam": ("gleam.toml",),
    "haskell": (".cabal", "stack.yaml", "cabal.project"),
    "ocaml": ("dune-project", "dune", ".opam"),
    "clojure": ("deps.edn", "project.clj"),
    "lean4": ("lakefile.lean", "lakefile.toml", "lean-toolchain"),
    "coq": ("_CoqProject", "_RocqProject"),
    "idris2": (".ipkg",),
    "agda": (".agda-lib",),
    "ada_spark": (".gpr", "alire.toml"),
    "fortran": ("fpm.toml",),
    "solidity": ("hardhat.config.js", "hardhat.config.ts", "foundry.toml"),
    "protobuf": ("buf.yaml", "buf.gen.yaml"),
    "graphql": (".graphqlrc", ".graphqlrc.json", "graphql.config.js"),
    "nix": ("flake.nix", "default.nix", "shell.nix"),
    "hcl_terraform": (".terraform.lock.hcl",),
    "kernel": ("Kbuild", "Kconfig"),
    "docker_iac": ("Dockerfile", "docker-compose.yml", "compose.yml", "compose.yaml"),
    "brightscript": ("manifest",),
    "typst": ("typst.toml",),
}

EXT_MARKERS: dict[str, str] = {
    ".ts": "js_ts", ".tsx": "js_ts", ".js": "js_ts", ".jsx": "js_ts", ".mjs": "js_ts", ".cjs": "js_ts",
    ".py": "python", ".pyi": "python",
    ".rs": "rust",
    ".go": "go",
    ".c": "c_cpp", ".cc": "c_cpp", ".cpp": "c_cpp", ".cxx": "c_cpp", ".h": "c_cpp", ".hh": "c_cpp", ".hpp": "c_cpp",
    ".m": "objc", ".mm": "objc",
    ".java": "jvm", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".sc": "scala",
    ".cs": "dotnet", ".fs": "fsharp", ".fsx": "fsharp",
    ".swift": "swift",
    ".dart": "dart",
    ".zig": "zig",
    ".nim": "nim", ".nims": "nim",
    ".cr": "crystal",
    ".d": "dlang",
    ".odin": "odin",
    ".v": "hdl_or_v",
    ".sv": "hdl", ".svh": "hdl", ".vh": "hdl", ".vhd": "vhdl", ".vhdl": "vhdl",
    ".rb": "ruby",
    ".php": "php",
    ".pl": "perl", ".pm": "perl", ".t": "perl",
    ".lua": "lua", ".luau": "luau",
    ".r": "r_lang", ".rmd": "r_lang",
    ".jl": "julia",
    ".ex": "elixir", ".exs": "elixir",
    ".erl": "erlang", ".hrl": "erlang",
    ".gleam": "gleam",
    ".hs": "haskell", ".lhs": "haskell",
    ".ml": "ocaml", ".mli": "ocaml",
    ".clj": "clojure", ".cljs": "clojure", ".cljc": "clojure",
    ".lean": "lean4",
    ".idr": "idris2",
    ".agda": "agda",
    ".lisp": "common_lisp", ".lsp": "common_lisp", ".asd": "common_lisp", ".el": "emacs_lisp",
    ".scm": "scheme", ".sld": "scheme",
    ".rkt": "racket",
    ".pro": "prolog",
    ".sql": "sql",
    ".graphql": "graphql", ".gql": "graphql",
    ".proto": "protobuf",
    ".sol": "solidity", ".move": "move",
    ".cu": "cuda", ".cuh": "cuda",
    ".glsl": "shaders", ".vert": "shaders", ".frag": "shaders", ".comp": "shaders",
    ".wgsl": "wgsl", ".hlsl": "hlsl", ".fx": "hlsl",
    ".f90": "fortran", ".f95": "fortran", ".f03": "fortran", ".f": "fortran",
    ".cob": "cobol", ".cbl": "cobol", ".cpy": "cobol",
    ".pas": "pascal", ".pp": "pascal", ".lpr": "pascal",
    ".adb": "ada_spark", ".ads": "ada_spark",
    ".fth": "forth", ".4th": "forth",
    ".sh": "shell", ".bash": "shell",
    ".ps1": "powershell", ".psm1": "powershell",
    ".awk": "awk",
    ".asm": "asm", ".s": "asm", ".nasm": "asm",
    ".brs": "brightscript",
    ".scad": "openscad",
    ".typ": "typst",
    ".nu": "nushell",
    ".nix": "nix",
    ".tf": "hcl_terraform", ".tfvars": "hcl_terraform", ".hcl": "hcl_terraform",
    ".bzl": "bazel",
    ".wat": "wasm_wat", ".wast": "wasm_wat", ".wasm": "wasm_wat",
    ".cmake": "cmake",
    ".bv2": "bloodv2",
}

ECOSYSTEM_CHECK_PLAN: dict[str, tuple[str, str]] = {
    "python": ("python -m py_compile <changed.py>  # or ruff check", "pytest"),
    "rust": ("cargo check -p <touched_crate> --tests", "cargo test --workspace && cargo clippy -- -D warnings"),
    "go": ("go vet ./<touched_pkg>", "go test ./..."),
    "c_cpp": ("# DEV-CHECK ONLY: ftlc --cache=off <file>  (or clang/gcc -fsyntax-only)", "clang/gcc/msvc release build + ctest/make test"),
    "jvm": ("javac -Xlint:all <file>  # or ./gradlew compileJava", "mvn test / ./gradlew test"),
    "kotlin": ("kotlinc -Werror <file>  # or ./gradlew compileKotlin", "./gradlew check"),
    "scala": ("scalac / sbt compile", "sbt test"),
    "dotnet": ("dotnet build --no-restore", "dotnet test"),
    "fsharp": ("dotnet build --no-restore", "dotnet test"),
    "swift": ("swift build", "swift test"),
    "dart": ("dart analyze", "dart test"),
    "objc": ("clang -fobjc-arc -fsyntax-only <file>", "xcodebuild/gnustep test"),
    "zig": ("zig ast-check <file>", "zig build test"),
    "nim": ("nim check <file>", "nimble test"),
    "crystal": ("crystal tool format --check && crystal build --no-codegen <file>", "crystal spec"),
    "dlang": ("dmd -o- <file>", "dub test"),
    "odin": ("odin check <dir>", "odin test <dir>"),
    "vlang": ("v -check-syntax <file>", "v test ."),
    "ruby": ("ruby -wc <file>", "bundle exec rspec/rake test"),
    "php": ("php -l <file>", "vendor/bin/phpunit"),
    "perl": ("perl -cw <file>", "prove -lr t"),
    "lua": ("luac -p <file>", "busted"),
    "luau": ("luau-analyze <file>", "luau test"),
    "r_lang": ("Rscript -e \"parse('<file>')\"", "Rscript -e \"testthat::test_local()\""),
    "julia": ("julia --project=. -e 'using Pkg; Pkg.instantiate()'", "julia --project=. -e 'using Pkg; Pkg.test()'"),
    "elixir": ("mix compile --warnings-as-errors", "mix test"),
    "erlang": ("rebar3 compile", "rebar3 eunit ct"),
    "gleam": ("gleam check", "gleam test"),
    "haskell": ("ghc -fno-code <file>", "cabal test / stack test"),
    "ocaml": ("dune build @check", "dune runtest"),
    "clojure": ("clojure -M:check  # clj-kondo", "clojure -M:test"),
    "lean4": ("lake build", "lake env lean --test"),
    "coq": ("coqc -R . <lib> <file>", "make validate"),
    "idris2": ("idris2 --check <file>", "idris2 --test-pkg"),
    "agda": ("agda --safe <file>", "agda --typecheck"),
    "common_lisp": ("sbcl --non-interactive --eval \"(compile-file ...)\"", "asdf:test-system"),
    "emacs_lisp": ("emacs --batch -f batch-byte-compile <file.el>", "ert-run-tests-batch-and-exit"),
    "move": ("aptos move compile  # or sui move build", "aptos move test / sui move test"),
    "scheme": ("chibi-scheme / guile compile check", "SRFI test runner"),
    "racket": ("raco make <file>", "raco test ."),
    "prolog": ("swipl -g halt -t 'consult(\"<file>\")'", "swipl run_tests"),
    "sql": ("sqlite3 :memory: < <schema.sql>  # or sqlfluff lint", "sqlfluff lint && db unit tests"),
    "graphql": ("graphql schema parse/validate", "schema contract tests"),
    "protobuf": ("protoc --descriptor_set_out=/dev/null <file>  # or buf lint", "buf breaking"),
    "solidity": ("solc --bin <file>  # or forge build", "forge test"),
    "cuda": ("nvcc -fsyntax-only <file>  # or clang -x cuda --cuda-host-only", "ctest / device smoke"),
    "shaders": ("glslangValidator <shader>", "spirv-val <spv>"),
    "wgsl": ("naga <shader.wgsl>", "wgpu headless test"),
    "hlsl": ("dxc -T ps_6_0 <shader.hlsl>  # or glslangValidator -D", "shader validation"),
    "hdl": ("verilator --lint-only <top.sv>", "iverilog / verilator sim"),
    "vhdl": ("ghdl -s <file.vhd>", "ghdl -r / vunit"),
    "fortran": ("gfortran -fsyntax-only <file>", "fpm test / ctest"),
    "cobol": ("cobc -fsyntax-only <file>", "cobc -x && unit runner"),
    "pascal": ("fpc -s <file>", "fpcunit"),
    "ada_spark": ("gnatmake -gnatc <file>  # or gnatprove --mode=check", "gnatprove --mode=prove"),
    "forth": ("gforth -e bye <file>", "forth test suite"),
    "shell": ("shellcheck <script.sh> && sh -n <script.sh>", "bats / shunit2"),
    "powershell": ("pwsh/powershell AST parse check", "Pester"),
    "awk": ("gawk --lint -f <script.awk> </dev/null", "awk regression tests"),
    "asm": ("as --64 <file.s> -o <out.o> && objdump -d <out.o>", "QEMU/host smoke"),
    "brightscript": ("roku brightscript static syntax check (manual/linter opt-in)", "Rooibos/BrightScript tests"),
    "openscad": ("openscad --check-parameters <file.scad>", "openscad export smoke"),
    "typst": ("typst compile <file.typ> /dev/null", "typst compile regression"),
    "nushell": ("nu --ide-check 0 <file.nu>", "nu script test"),
    "nix": ("nix-instantiate --parse <file.nix>", "nix flake check"),
    "hcl_terraform": ("terraform validate  # or tofu validate", "tofu test"),
    "bazel": ("bazel query //...  # starlark syntax", "bazel test //..."),
    "wasm_wat": ("wat2wasm --no-check <file.wat> -o /dev/null", "wasm-validate / wasmtime"),
    "kernel": ("freestanding header/Kbuild static check inside CCR-6 sandbox", "QEMU / kunit inside isolated VM"),
    "bloodv2": ("python tools/bv2emit/bv2parse.py <file.bv2>", "bv2emit round-trip + native host verify"),
}


def _resolve_v_ambiguous(root: Path, has_vmod: bool, has_hdl_markers: bool) -> str:
    if has_vmod and not has_hdl_markers:
        return "vlang"
    if has_hdl_markers:
        return "hdl"
    # Default heuristic: check if .sv/.svh/.vh or verilator/yosys exist in name/root
    return "hdl"


def detect_workspace(repo_dir: Path, *, target_os: str | None = None) -> dict[str, Any]:
    root = repo_dir.resolve()
    if not root.is_dir() or repo_dir.is_symlink():
        raise ValueError(f"repo_dir must be a non-symlink directory: {repo_dir}")

    plat = (target_os or ("windows" if os.name == "nt" else sys.platform)).lower()
    is_win = plat.startswith("win")

    ecosystems: set[str] = set()
    primary_ecosystems: set[str] = set()
    configs_found: list[str] = []
    opaque_triggers: set[str] = set()
    env_state: dict[str, bool] = {
        "node_modules_present": (root / "node_modules").is_dir(),
        "venv_present": (root / ".venv").is_dir() or (root / "venv").is_dir(),
        "cargo_target_present": (root / "target").is_dir(),
        "compile_commands_present": (root / "compile_commands.json").is_file(),
        "tsconfig_present": (root / "tsconfig.json").is_file(),
        "license_present": any((root / n).is_file() for n in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE")),
    }
    ext_counts: dict[str, int] = {}
    scanned = 0
    content_probes = 0
    truncated = False
    saw_v_ext = False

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
                mapped = EXT_MARKERS[ext]
                if mapped == "hdl_or_v":
                    saw_v_ext = True
                else:
                    ecosystems.add(mapped)
                    if "/contrib/" not in f"/{rel.lower()}":
                        primary_ecosystems.add(mapped)
                ext_counts[ext] = ext_counts.get(ext, 0) + 1

            for eco, markers in ECOSYSTEM_MARKERS.items():
                if fname in markers or (ext and ext in markers):
                    # Avoid tagging generic "manifest" unless brightscript or root Roku file
                    if eco == "brightscript" and fname == "manifest":
                        if "brightscript" not in ecosystems and content_probes < MAX_CONTENT_PROBES:
                            content_probes += 1
                            try:
                                if "bs_const" in fpath.read_text(encoding="utf-8", errors="ignore")[:512] or "ui_resolutions" in fpath.read_text(encoding="utf-8", errors="ignore")[:512]:
                                    ecosystems.add("brightscript")
                            except OSError:
                                pass
                        continue
                    ecosystems.add(eco)
                    if "/contrib/" not in f"/{rel.lower()}":
                        primary_ecosystems.add(eco)
                    if len(configs_found) < 96 and rel not in configs_found:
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
            elif fname == "build.zig":
                opaque_triggers.add("zig_comptime_build_script")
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

    if saw_v_ext:
        resolved = _resolve_v_ambiguous(root, "vlang" in ecosystems, "hdl" in ecosystems or (root / "Makefile").is_file() and any("veril" in c.lower() for c in configs_found))
        ecosystems.add(resolved)

    if "go" in ecosystems and "c_cpp" in ecosystems:
        opaque_triggers.add("go_cgo_possible_native_bridge")

    setup_steps: list[str] = []
    tier0_checks: list[str] = []
    tier2_release: list[str] = []

    if "js_ts" in ecosystems:
        if (root / "pnpm-lock.yaml").is_file():
            setup_steps.append("pnpm install --ignore-scripts --frozen-lockfile")
        elif (root / "package-lock.json").is_file():
            setup_steps.append("npm ci --ignore-scripts")
        elif (root / "yarn.lock").is_file():
            setup_steps.append("yarn install --ignore-scripts --immutable")
        elif (root / "bun.lockb").is_file() or (root / "bun.lock").is_file():
            setup_steps.append("bun install --ignore-scripts --frozen-lockfile")
        elif (root / "package.json").is_file():
            setup_steps.append("npm install --ignore-scripts")
        tier0_checks.append(
            "npx tsc --noEmit --incremental" if is_win else "ftl-ts --noEmit --incremental  # beta; release uses tsc"
        )
        tier2_release.append("npx tsc --noEmit && npm test")
    if "python" in ecosystems and not env_state["venv_present"]:
        setup_steps.append("python -m venv .venv  # opt-in; uv venv preferred when installed")
    if "ruby" in ecosystems:
        setup_steps.append("bundle install --frozen  # opt-in; review Gemfile before running")
    if "php" in ecosystems:
        setup_steps.append("composer install --no-scripts --no-plugins  # opt-in")
    if "dotnet" in ecosystems or "fsharp" in ecosystems:
        setup_steps.append("dotnet restore --locked-mode  # opt-in")

    for eco in sorted(ecosystems):
        plan = ECOSYSTEM_CHECK_PLAN.get(eco)
        if plan:
            t0_cmd, t2_cmd = plan
            if t0_cmd not in tier0_checks:
                tier0_checks.append(t0_cmd)
            if t2_cmd not in tier2_release:
                tier2_release.append(t2_cmd)

    return {
        "schema": "bloodv2.nexus-workspace.v2",
        "project_name": root.name,
        "target_os": plat,
        "ecosystems": sorted(ecosystems),
        "primary_ecosystems": sorted(primary_ecosystems),
        "contrib_ecosystems": sorted(ecosystems - primary_ecosystems),
        "configs_found": configs_found[:96],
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


def emit_starter_bundle(cfg: dict[str, Any], out_dir: Path) -> list[str]:
    """Write opt-in starter workspace config files (zero auto-execution)."""
    if out_dir.exists() and out_dir.is_symlink():
        raise ValueError(f"refusing symlink out_dir: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    ws_path = out_dir / "nexus-workspace.json"
    ws_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    written.append(ws_path.name)

    ps_lines = [
        "# Generated opt-in Route C dev-check script (CCR-2/CCR-6: never auto-executed).",
        f"# Project: {cfg['project_name']} | Ecosystems: {', '.join(cfg['ecosystems']) or 'none'}",
        "$ErrorActionPreference = 'Stop'",
        "Write-Host '== Opt-in setup steps (review manually before running) =='",
    ]
    for s in cfg["opt_in_setup_steps"]:
        ps_lines.append(f"# {s}")
    ps_lines.append("Write-Host '== Tier-0 inner-loop checks (review & uncomment as needed) =='")
    for c in cfg["tier0_inner_checks"]:
        ps_lines.append(f"# {c}")
    ps_path = out_dir / "dev-check.ps1"
    ps_path.write_text("\n".join(ps_lines) + "\n", encoding="utf-8")
    written.append(ps_path.name)

    sh_lines = [
        "#!/usr/bin/env sh",
        "# Generated opt-in Route C dev-check script (CCR-2/CCR-6: never auto-executed).",
        f"# Project: {cfg['project_name']} | Ecosystems: {', '.join(cfg['ecosystems']) or 'none'}",
        "set -eu",
        "# Opt-in setup steps:",
    ]
    for s in cfg["opt_in_setup_steps"]:
        sh_lines.append(f"# {s}")
    sh_lines.append("# Tier-0 inner-loop checks:")
    for c in cfg["tier0_inner_checks"]:
        sh_lines.append(f"# {c}")
    sh_path = out_dir / "dev-check.sh"
    sh_path.write_text("\n".join(sh_lines) + "\n", encoding="utf-8")
    written.append(sh_path.name)

    if "js_ts" in cfg["ecosystems"] and not cfg["env_state"].get("tsconfig_present"):
        ts_snip = {
            "compilerOptions": {
                "target": "ES2022",
                "module": "NodeNext",
                "moduleResolution": "NodeNext",
                "strict": True,
                "noEmit": True,
                "incremental": True,
                "skipLibCheck": True,
            },
            "include": ["src/**/*"],
        }
        ts_path = out_dir / ".nexus-tsconfig-snippet.json"
        ts_path.write_text(json.dumps(ts_snip, indent=2) + "\n", encoding="utf-8")
        written.append(ts_path.name)

    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Auto-detect workspace ecosystems and emit nexus-workspace.json")
    ap.add_argument("repo_dir", type=Path)
    ap.add_argument("--out", type=Path, default=None, help="Optional path to write nexus-workspace.json")
    ap.add_argument("--emit-configs", type=Path, default=None, help="Optional directory for opt-in starter config bundle")
    ap.add_argument("--os", dest="target_os", default=None)
    args = ap.parse_args(argv)
    cfg = detect_workspace(args.repo_dir, target_os=args.target_os)
    if args.emit_configs is not None:
        files = emit_starter_bundle(cfg, args.emit_configs)
        print(json.dumps({"ok": True, "emitted_dir": str(args.emit_configs), "files": files, "ecosystems": cfg["ecosystems"]}, indent=2))
        return 0
    text = json.dumps(cfg, indent=2) + "\n"
    if args.out is not None:
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
