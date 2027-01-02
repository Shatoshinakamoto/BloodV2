#!/usr/bin/env python3
"""Automatic zero-friction project & workspace config detector/generator v3 (stdlib only).

Scans ANY local repository directory read-only and generates a ready-to-use
`nexus-workspace.json` (plus optional `--emit-configs <out_dir>` one-command
starter bundle: `nexus-workspace.json`, `dev-check.ps1`, `dev-check.sh`,
`.nexus-editorconfig`, `.vscode/tasks.nexus.json`, optional `.nexus-tsconfig-snippet.json`,
and optional `.nexus-clangd.yaml`) covering 100+ languages, stacks, toolchains, and formats.

Security controls:
  - Read-only directory walk; refuses symlinks & escapes (CWE-22, CWE-59).
  - Hard caps on walked entries (4,096), depth (4), and content probes (64) (CWE-400).
  - Never executes `postinstall`, `setup.py`, `build.rs`, or package managers (CWE-78).
  - `--emit-configs` writes pure opt-in config/helper files; never auto-executes (CCR-2/CCR-6).
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path, PurePath, PureWindowsPath
from typing import Any

MAX_WALK_ENTRIES = 4096
MAX_DEPTH = 4
MAX_CONTENT_PROBES = 64
_BARE_DRIVE_RE = re.compile(r"^[A-Za-z]:\Z")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_ASCII_FOLD_TABLE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_WIN_RESERVED_DEVICES = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})
SKIP_DIRS = {
    ".git", "node_modules", "target", ".venv", "venv", "dist", "build",
    "__pycache__", ".next", ".cache", "zig-cache", "zig-out", "_build",
    ".lake", ".stack-work", "obj", "bin", "HistoryTest",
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
    "just": ("justfile", "Justfile"),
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
    "elm": ("elm.json",),
    "purescript": ("spago.yaml", "spago.dhall"),
    "rescript": ("rescript.json", "bsconfig.json"),
    "lean4": ("lakefile.lean", "lakefile.toml", "lean-toolchain"),
    "coq": ("_CoqProject", "_RocqProject"),
    "idris2": (".ipkg",),
    "agda": (".agda-lib",),
    "ada_spark": (".gpr", "alire.toml"),
    "fortran": ("fpm.toml",),
    "solidity": ("hardhat.config.js", "hardhat.config.ts", "foundry.toml"),
    "protobuf": ("buf.yaml", "buf.gen.yaml"),
    "graphql": (".graphqlrc", ".graphqlrc.json", "graphql.config.js"),
    "gdscript": ("project.godot",),
    "haxe": ("haxelib.json",),
    "pony": ("corral.json",),
    "helm": ("Chart.yaml",),
    "ansible": ("ansible.cfg",),
    "nix": ("flake.nix", "default.nix", "shell.nix"),
    "hcl_terraform": (".terraform.lock.hcl",),
    "kernel": ("Kbuild", "Kconfig"),
    "docker_iac": ("Dockerfile", "docker-compose.yml", "compose.yml", "compose.yaml"),
    "brightscript": ("manifest",),
    "typst": ("typst.toml",),
    "cue": ("cue.mod",),
    "kcl": ("kcl.mod",),
}

EXT_MARKERS: dict[str, str] = {
    ".ts": "js_ts", ".tsx": "js_ts", ".js": "js_ts", ".jsx": "js_ts", ".mjs": "js_ts", ".cjs": "js_ts",
    ".svelte": "svelte", ".vue": "vue", ".astro": "astro", ".mdx": "mdx",
    ".html": "html", ".htm": "html", ".css": "css", ".scss": "scss", ".sass": "scss", ".less": "css",
    ".coffee": "coffeescript", ".elm": "elm", ".purs": "purescript", ".res": "rescript", ".resi": "rescript",
    ".py": "python", ".pyi": "python",
    ".rs": "rust",
    ".go": "go",
    ".c": "c_cpp", ".cc": "c_cpp", ".cpp": "c_cpp", ".cxx": "c_cpp", ".h": "c_cpp", ".hh": "c_cpp", ".hpp": "c_cpp",
    ".m": "objc", ".mm": "objc",
    ".java": "jvm", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".sc": "scala", ".groovy": "groovy",
    ".cs": "dotnet", ".fs": "fsharp", ".fsx": "fsharp", ".vb": "dotnet",
    ".swift": "swift", ".dart": "dart",
    ".zig": "zig", ".nim": "nim", ".nims": "nim", ".cr": "crystal", ".d": "dlang", ".odin": "odin",
    ".ha": "hare",
    ".v": "hdl_or_v", ".sv": "hdl", ".svh": "hdl", ".vh": "hdl", ".vhd": "vhdl", ".vhdl": "vhdl",
    ".rb": "ruby", ".php": "php", ".pl": "perl", ".pm": "perl", ".raku": "raku", ".rakumod": "raku",
    ".lua": "lua", ".luau": "luau", ".r": "r_lang", ".rmd": "r_lang", ".jl": "julia",
    ".ex": "elixir", ".exs": "elixir", ".erl": "erlang", ".hrl": "erlang", ".gleam": "gleam",
    ".hs": "haskell", ".lhs": "haskell", ".ml": "ocaml", ".mli": "ocaml",
    ".clj": "clojure", ".cljs": "clojure", ".cljc": "clojure",
    ".lean": "lean4", ".idr": "idris2", ".agda": "agda", ".dfy": "dafny", ".tla": "tla", ".als": "alloy", ".fst": "fstar",
    ".lisp": "common_lisp", ".lsp": "common_lisp", ".asd": "common_lisp", ".el": "emacs_lisp",
    ".scm": "scheme", ".sld": "scheme", ".rkt": "racket", ".pro": "prolog",
    ".sql": "sql", ".graphql": "graphql", ".gql": "graphql",
    ".proto": "protobuf", ".capnp": "capnp", ".fbs": "flatbuffers", ".avsc": "avro", ".thrift": "thrift",
    ".sol": "solidity", ".vy": "vyper", ".move": "move",
    ".cue": "cue", ".rego": "rego", ".jsonnet": "jsonnet", ".libsonnet": "jsonnet", ".dhall": "dhall", ".ncl": "nickel", ".k": "kcl",
    ".cu": "cuda", ".cuh": "cuda", ".cl": "opencl",
    ".glsl": "shaders", ".vert": "shaders", ".frag": "shaders", ".comp": "shaders",
    ".wgsl": "wgsl", ".hlsl": "hlsl", ".fx": "hlsl", ".slang": "slang",
    ".gd": "gdscript", ".hx": "haxe", ".vala": "vala", ".u": "unison", ".pony": "pony", ".red": "red",
    ".p4": "p4", ".bt": "bpftrace", ".bqn": "bqn", ".mzn": "minizinc", ".ahk": "autohotkey", ".nsi": "nsis",
    ".st": "smalltalk_or_plc", ".mat": "matlab", ".gcode": "gcode",
    ".f90": "fortran", ".f95": "fortran", ".f03": "fortran", ".f": "fortran",
    ".cob": "cobol", ".cbl": "cobol", ".cpy": "cobol",
    ".pas": "pascal", ".pp": "pascal", ".lpr": "pascal",
    ".adb": "ada_spark", ".ads": "ada_spark",
    ".fth": "forth", ".4th": "forth",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".fish": "shell",
    ".ps1": "powershell", ".psm1": "powershell", ".awk": "awk",
    ".asm": "asm", ".s": "asm", ".nasm": "asm",
    ".brs": "brightscript", ".scad": "openscad", ".typ": "typst", ".ly": "lilypond", ".adoc": "asciidoc", ".tex": "latex",
    ".nu": "nushell", ".nix": "nix", ".tf": "hcl_terraform", ".tfvars": "hcl_terraform", ".hcl": "hcl_terraform",
    ".bzl": "bazel", ".wat": "wasm_wat", ".wast": "wasm_wat", ".wasm": "wasm_wat", ".wit": "wit",
    ".cmake": "cmake", ".ll": "llvm_ir", ".bv2": "bloodv2",
}

ECOSYSTEM_CHECK_PLAN: dict[str, tuple[str, str]] = {
    "python": ("python -m py_compile <changed.py>  # or ruff check", "pytest"),
    "rust": ("cargo check -p <touched_crate> --tests", "cargo test --workspace && cargo clippy -- -D warnings"),
    "go": ("go vet ./<touched_pkg>", "go test ./..."),
    "c_cpp": ("# DEV-CHECK ONLY: ftlc --cache=off <file>  (or clang/gcc -fsyntax-only)", "clang/gcc/msvc release build + ctest/make test"),
    "jvm": ("javac -Xlint:all <file>  # or ./gradlew compileJava", "mvn test / ./gradlew test"),
    "kotlin": ("kotlinc -Werror <file>  # or ./gradlew compileKotlin", "./gradlew check"),
    "scala": ("scalac / sbt compile", "sbt test"),
    "groovy": ("groovyc <file.groovy>", "./gradlew test"),
    "dotnet": ("dotnet build --no-restore", "dotnet test"),
    "fsharp": ("dotnet build --no-restore", "dotnet test"),
    "swift": ("swift build", "swift test"),
    "dart": ("dart analyze", "dart test"),
    "objc": ("clang -fobjc-arc -fsyntax-only <file>", "xcodebuild/gnustep test"),
    "zig": ("zig ast-check <file>", "zig build test"),
    "nim": ("nim check <file>", "nimble test"),
    "crystal": ("crystal build --no-codegen <file>", "crystal spec"),
    "dlang": ("dmd -o- <file>", "dub test"),
    "odin": ("odin check <dir>", "odin test <dir>"),
    "vlang": ("v -check-syntax <file>", "v test ."),
    "hare": ("hare check", "hare test"),
    "ruby": ("ruby -wc <file>", "bundle exec rspec/rake test"),
    "php": ("php -l <file>", "vendor/bin/phpunit"),
    "perl": ("perl -cw <file>", "prove -lr t"),
    "raku": ("raku -c <file>", "zef test ."),
    "lua": ("luac -p <file>", "busted"),
    "luau": ("luau-analyze <file>", "luau test"),
    "r_lang": ("Rscript -e \"parse('<file>')\"", "Rscript -e \"testthat::test_local()\""),
    "julia": ("julia --project=. -e 'using Pkg; Pkg.status()'", "julia --project=. -e 'using Pkg; Pkg.test()'"),
    "elixir": ("mix compile --warnings-as-errors", "mix test"),
    "erlang": ("rebar3 compile", "rebar3 eunit ct"),
    "gleam": ("gleam check", "gleam test"),
    "haskell": ("ghc -fno-code <file>", "cabal test / stack test"),
    "ocaml": ("dune build @check", "dune runtest"),
    "clojure": ("clj-kondo --lint src", "clojure -M:test"),
    "elm": ("elm make --output=/dev/null", "elm-test"),
    "purescript": ("spago build", "spago test"),
    "rescript": ("npx rescript", "npm test"),
    "lean4": ("lake build", "lake env lean --test"),
    "coq": ("coqc -R . <lib> <file>", "make validate"),
    "idris2": ("idris2 --check <file>", "idris2 --test-pkg"),
    "agda": ("agda --safe <file>", "agda --typecheck"),
    "dafny": ("dafny verify <file.dfy>", "dafny test <file.dfy>"),
    "tla": ("tlc <spec.tla>", "tlc model check"),
    "common_lisp": ("sbcl --non-interactive --eval \"(compile-file ...)\"", "asdf:test-system"),
    "emacs_lisp": ("emacs --batch -f batch-byte-compile <file.el>", "ert-run-tests-batch-and-exit"),
    "scheme": ("chibi-scheme / guile compile check", "SRFI test runner"),
    "racket": ("raco make <file>", "raco test ."),
    "prolog": ("swipl -g halt -t 'consult(\"<file>\")'", "swipl run_tests"),
    "sql": ("sqlite3 :memory: < <schema.sql>  # or sqlfluff lint", "sqlfluff lint && db tests"),
    "graphql": ("graphql schema parse/validate", "schema contract tests"),
    "protobuf": ("protoc --descriptor_set_out=/dev/null <file>  # or buf lint", "buf breaking"),
    "solidity": ("solc --bin <file>  # or forge build", "forge test"),
    "move": ("aptos move compile  # or sui move build", "aptos move test / sui move test"),
    "cue": ("cue vet ./...", "cue eval ./..."),
    "rego": ("opa check <policy.rego>", "opa test ."),
    "jsonnet": ("jsonnetfmt --test <file.jsonnet>", "jsonnet unit tests"),
    "dhall": ("dhall lint --check <file.dhall>", "dhall test"),
    "cuda": ("nvcc -fsyntax-only <file>", "ctest / device smoke"),
    "shaders": ("glslangValidator <shader>", "spirv-val <spv>"),
    "wgsl": ("naga <shader.wgsl>", "wgpu headless test"),
    "hlsl": ("dxc -T ps_6_0 <shader.hlsl>", "shader validation"),
    "slang": ("slangc <shader.slang> -target spirv", "spirv-val"),
    "hdl": ("verilator --lint-only <top.sv>", "iverilog / verilator sim"),
    "vhdl": ("ghdl -s <file.vhd>", "ghdl -r / vunit"),
    "fortran": ("gfortran -fsyntax-only <file>", "fpm test / ctest"),
    "cobol": ("cobc -fsyntax-only <file>", "cobc -x && unit runner"),
    "pascal": ("fpc -s <file>", "fpcunit"),
    "ada_spark": ("gnatmake -gnatc <file>", "gnatprove --mode=prove"),
    "forth": ("gforth -e bye <file>", "forth test suite"),
    "shell": ("shellcheck <script.sh> && sh -n <script.sh>", "bats / shunit2"),
    "powershell": ("pwsh/powershell AST parse check", "Pester"),
    "awk": ("gawk --lint -f <script.awk> </dev/null", "awk regression tests"),
    "asm": ("as --64 <file.s> -o <out.o> && objdump -d <out.o>", "QEMU/host smoke"),
    "brightscript": ("roku brightscript static syntax check (manual/linter opt-in)", "Rooibos tests"),
    "gdscript": ("godot --headless --check-only", "gdUnit4 headless"),
    "openscad": ("openscad --check-parameters <file.scad>", "openscad export smoke"),
    "typst": ("typst compile <file.typ> /dev/null", "typst compile regression"),
    "nushell": ("nu --ide-check 0 <file.nu>", "nu script test"),
    "nix": ("nix-instantiate --parse <file.nix>", "nix flake check"),
    "hcl_terraform": ("terraform validate  # or tofu validate", "tofu test"),
    "bazel": ("bazel query //...", "bazel test //..."),
    "wasm_wat": ("wat2wasm --no-check <file.wat> -o /dev/null", "wasm-validate / wasmtime"),
    "llvm_ir": ("llvm-as <file.ll> -o /dev/null", "opt -verify <file.ll>"),
    "kernel": ("freestanding header/Kbuild static check inside CCR-6 sandbox", "QEMU / kunit inside VM"),
    "bloodv2": ("python tools/bv2emit/bv2parse.py <file.bv2>", "bv2emit round-trip + native host verify"),
}


def _build_marker_maps() -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    exact: dict[str, list[str]] = {}
    by_ext: dict[str, list[str]] = {}
    for eco, markers in ECOSYSTEM_MARKERS.items():
        for m in markers:
            target = by_ext if m.startswith(".") else exact
            target.setdefault(m, []).append(eco)
    return (
        {k: tuple(v) for k, v in exact.items()},
        {k: tuple(v) for k, v in by_ext.items()},
    )


EXACT_MARKER_MAP, EXT_ECO_MARKER_MAP = _build_marker_maps()
CONFIG_FORMAT_EXTS = frozenset((".toml", ".yaml", ".yml", ".json", ".xml", ".ini", ".csv", ".tsv", ".md"))


def path_has_control_byte(path: str | Path) -> bool:
    """Return True if `path` contains an ASCII control char (`0x00..=0x1f` or `0x7f`) (#14711)."""
    text = str(path)
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            return True
    return False


def _next_segment_span(text: str, start: int, seps: str) -> tuple[int, int] | None:
    """Return `(seg_start, seg_end)` for the next non-empty path segment (#14695)."""
    n = len(text)
    i = start
    while i < n and text[i] in seps:
        i += 1
    if i >= n:
        return None
    j = i
    while j < n and text[j] not in seps:
        j += 1
    return (i, j)


def _win_root_end(text: str) -> int:
    """Return byte/char index immediately after a non-verbatim Windows root prefix (#14695)."""
    n = len(text)
    if n >= 2 and text[0].isascii() and text[0].isalpha() and text[1] == ":":
        if n >= 3 and text[2] in ("\\", "/"):
            return 3
        return 2
    if n >= 2 and text[0] in ("\\", "/") and text[1] in ("\\", "/"):
        # UNC prefix: skip `\\server\share\` (or `\\server\share`)
        s1 = _next_segment_span(text, 2, "\\/")
        if s1 is None:
            return n
        s2 = _next_segment_span(text, s1[1], "\\/")
        if s2 is None:
            return s1[1]
        end = s2[1]
        while end < n and text[end] in ("\\", "/"):
            end += 1
        return end
    if n >= 1 and text[0] in ("\\", "/"):
        return 1
    return 0


def has_parent_segment_in(path: str | Path, flavor: str = "posix") -> bool:
    """Detect exact `..` parent segments on a single shared segment-span scanner (#14695).

    - `posix`: splits strictly on `/` only.
    - `windows`: strict verbatim `\\\\?\\` paths scan literal `\\` only across the full path;
      other Windows paths skip the root prefix and scan both `/` and `\\`.
    """
    text = str(path)
    if flavor == "posix":
        pos = 0
        seps = "/"
    elif flavor == "windows":
        if text.startswith("\\\\?\\"):
            pos = 0
            seps = "\\"
        else:
            pos = _win_root_end(text)
            seps = "\\/"
    else:
        raise ValueError(f"unsupported path flavor: {flavor!r}")
    while True:
        span = _next_segment_span(text, pos, seps)
        if span is None:
            return False
        s, e = span
        if e - s == 2 and text[s:e] == "..":
            return True
        pos = e


def is_win_reserved_device_name(segment: str) -> bool:
    """Return True if a path segment names a Windows reserved DOS device (#14867, #14978)."""
    stem = segment.split(".", 1)[0].rstrip(" .").translate(_ASCII_FOLD_TABLE)
    return stem in _WIN_RESERVED_DEVICES


def _check_windows_rel_segments(text: str, label: str) -> None:
    """Reject NTFS streams, trailing dot/space segments, and reserved DOS devices (#14867, #14978, CWE-22)."""
    for seg in text.replace("\\", "/").split("/"):
        if not seg or seg == ".":
            continue
        if ":" in seg:
            raise ValueError(f"unsafe NTFS stream/colon in {label}: {text!r} (CWE-22)")
        if seg.endswith((".", " ")):
            raise ValueError(f"unsafe trailing dot/space in {label}: {text!r} (CWE-22)")
        if is_win_reserved_device_name(seg):
            raise ValueError(f"unsafe Windows reserved device name in {label}: {text!r} (CWE-22)")


def check_manifest_rel_path(rel: str | Path, label: str = "manifest path") -> str:
    """Validate a lexical relative manifest/cache path (#14497, #14695, #14711, #14867, #14978, CWE-22)."""
    if not isinstance(rel, (str, Path)):
        raise ValueError(f"invalid {label}: expected path string (CWE-22)")
    text = str(rel)
    if not text:
        raise ValueError(f"unsafe empty {label} (CWE-22)")
    if path_has_control_byte(text):
        raise ValueError(f"unsafe control byte in {label}: {text!r} (CWE-22)")
    if text.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(text):
        raise ValueError(f"unsafe rooted/drive {label}: {text!r} (CWE-22)")
    if has_parent_segment_in(text, "windows"):
        raise ValueError(f"unsafe traversal in {label}: {text!r} (CWE-22)")
    _check_windows_rel_segments(text, label)
    return text


def is_bare_drive_prefix(raw: str | Path) -> bool:
    """Return True for Windows bare drive prefixes like 'C:' or 'A:' (#14329)."""
    return bool(_BARE_DRIVE_RE.fullmatch(str(raw)))


def normalize_drive_root(raw: str | Path) -> str:
    """Normalize Windows bare drive prefixes ('C:' -> 'C:\\\\') so joins never collapse (#14329)."""
    text = str(raw)
    if _BARE_DRIVE_RE.fullmatch(text):
        return text + "\\"
    return text


def safe_join_path(base: str | Path, *parts: str) -> Path | PurePath:
    """Join relative segments onto `base` without Windows bare drive-prefix collapse (#14329, #14695, #14711, CWE-22)."""
    base_raw = str(base)
    if path_has_control_byte(base_raw):
        raise ValueError(f"unsafe control byte in base path: {base_raw!r} (CWE-22)")
    base_str = normalize_drive_root(base_raw)
    out: Path | PurePath = (
        PureWindowsPath(base_str)
        if _DRIVE_PREFIX_RE.match(base_str) and os.name != "nt"
        else Path(base_str)
    )
    for part in parts:
        if not isinstance(part, str) or not part:
            raise ValueError(f"unsafe empty path part: {part!r} (CWE-22)")
        if path_has_control_byte(part):
            raise ValueError(f"unsafe control byte in path part: {part!r} (CWE-22)")
        if part.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(part):
            raise ValueError(f"unsafe rooted/drive path part: {part!r} (CWE-22)")
        if has_parent_segment_in(part, "windows"):
            raise ValueError(f"unsafe traversal path part: {part!r} (CWE-22)")
        _check_windows_rel_segments(part, "path part")
        segs = part.replace("\\", "/").split("/")
        out = out.joinpath(*[s for s in segs if s and s != "."])
    return out


def _supports_posix_file_mode() -> bool:
    """True on POSIX hosts supporting `os.fchmod` mode preservation/enforcement (#14673, #14781)."""
    return os.name != "nt" and hasattr(os, "fchmod")


def write_atomic(
    path: str | Path,
    data: bytes,
    *,
    file_mode: int | None = None,
) -> Path:
    """Atomically replace `path` preserving existing regular-file `0o777` mode (#14673, #14781, #14857).

    - Refuses ASCII control bytes in `path` (CWE-22) and symlink/reparse targets (CWE-59).
    - Refuses existing non-regular targets (directories, FIFOs, devices).
    - On POSIX, stages temp file at `0o600`, applies `file_mode` (or preserved `st_mode & 0o777`,
      stripping `0o7000`, defaulting to `0o644` for new files or `st_mode == 0`) via `os.fchmod`
      before `os.replace`.
    - On Windows, skips POSIX `fchmod` (new/replaced files inherit parent ACL).
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError(f"write_atomic expects bytes, got {type(data).__name__}")
    raw_path = str(path)
    if not raw_path or path_has_control_byte(raw_path):
        raise ValueError(f"unsafe write_atomic target path: {raw_path!r} (CWE-22)")
    if file_mode is not None:
        if isinstance(file_mode, bool) or not isinstance(file_mode, int) or not (0 <= file_mode <= 0o777):
            raise ValueError(f"invalid file_mode: {file_mode!r} (expected 0..0o777)")

    target = Path(normalize_drive_root(raw_path))
    refuse_if_symlink(target, "write_atomic target")

    target_mode: int = 0o644 if file_mode is None else file_mode
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular write_atomic target: {target} (CWE-59)")
        if file_mode is None and _supports_posix_file_mode():
            existing = stat.S_IMODE(st.st_mode) & 0o777
            target_mode = existing if existing != 0 else 0o644

    parent = target.parent
    if not parent.is_dir():
        raise FileNotFoundError(f"parent directory does not exist: {parent}")

    fd, tmp_name = tempfile.mkstemp(dir=parent, prefix=".bv2tmp_", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(bytes(data))
            fh.flush()
            if _supports_posix_file_mode():
                os.fchmod(fh.fileno(), target_mode)
        os.replace(tmp_name, target)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return target


def is_symlink_or_reparse(path: str | Path) -> bool:
    """Refuse POSIX symlinks and Windows symlink/junction reparse points via `os.lstat` (#14391, CWE-59)."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return reparse_tag in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT)


def refuse_if_symlink(path: str | Path, label: str = "path") -> None:
    """Fail closed via `os.lstat` if `path` exists and is a symlink or reparse junction (#14391, CWE-59)."""
    try:
        is_link = is_symlink_or_reparse(path)
    except FileNotFoundError:
        return
    if is_link:
        raise ValueError(f"refusing symlink {label}: {path} (CWE-59)")


def detect_workspace(repo_dir: Path, *, target_os: str | None = None) -> dict[str, Any]:
    raw_repo = Path(normalize_drive_root(repo_dir))
    refuse_if_symlink(raw_repo, "repo_dir")
    root = raw_repo.resolve()
    if not root.is_dir():
        raise ValueError(f"repo_dir must be a non-symlink directory: {repo_dir}")

    plat = (target_os or ("windows" if os.name == "nt" else sys.platform)).lower()
    is_win = plat.startswith("win")
    root_name_low = root.name.lower()
    plc_hint = ("plc" in root_name_low) or ("beremiz" in root_name_low)

    ecosystems: set[str] = set()
    primary_ecosystems: set[str] = set()
    config_formats: set[str] = set()
    configs_found: list[str] = []
    configs_seen: set[str] = set()
    opaque_triggers: set[str] = set()
    def _safe_is_dir(p: Path) -> bool:
        try:
            return (not is_symlink_or_reparse(p)) and p.is_dir()
        except OSError:
            return False

    def _safe_is_file(p: Path) -> bool:
        try:
            return (not is_symlink_or_reparse(p)) and p.is_file()
        except OSError:
            return False

    with os.scandir(root) as root_it:
        has_license = False
        for ent in root_it:
            try:
                if is_symlink_or_reparse(ent.path):
                    continue
                if ent.is_file(follow_symlinks=False) and (
                    ent.name in ("LICENSE", "LICENCE", "COPYING")
                    or ent.name.upper().startswith(("LICENSE-", "LICENSE.", "LICENCE-", "LICENCE.", "COPYING-", "COPYING."))
                ):
                    has_license = True
                    break
            except OSError:
                continue
    env_state: dict[str, bool] = {
        "node_modules_present": _safe_is_dir(root / "node_modules"),
        "venv_present": _safe_is_dir(root / ".venv") or _safe_is_dir(root / "venv"),
        "cargo_target_present": _safe_is_dir(root / "target"),
        "compile_commands_present": _safe_is_file(root / "compile_commands.json"),
        "tsconfig_present": _safe_is_file(root / "tsconfig.json"),
        "clangd_present": _safe_is_file(root / ".clangd"),
        "editorconfig_present": _safe_is_file(root / ".editorconfig"),
        "license_present": has_license,
    }
    ext_counts: dict[str, int] = {}
    scanned = 0
    content_probes = 0
    truncated = False
    saw_v_ext = False

    # Iterative level-order BFS via os.scandir(): reuses cached WIN32_FIND_DATA / d_type
    # and ensures top-level stacks are always discovered before deep subtrees hit MAX_WALK_ENTRIES.
    queue: collections.deque[tuple[str, str, int, bool]] = collections.deque([(str(root), "", 0, False)])
    while queue and not truncated:
        cur_str, rel_prefix, depth, dir_in_contrib = queue.popleft()
        sub_dirs: list[tuple[str, str, int, bool]] = []
        file_entries: list[tuple[str, str]] = []
        try:
            with os.scandir(cur_str) as it:
                for ent in it:
                    name = ent.name
                    try:
                        if is_symlink_or_reparse(ent.path):
                            continue
                        if ent.is_dir(follow_symlinks=False):
                            if depth < MAX_DEPTH and name not in SKIP_DIRS:
                                child_rel = f"{rel_prefix}{name}/" if rel_prefix else f"{name}/"
                                sub_dirs.append((ent.path, child_rel, depth + 1, dir_in_contrib or name.lower() == "contrib"))
                        else:
                            file_entries.append((name, ent.path))
                    except OSError:
                        continue
        except OSError:
            continue
        if sub_dirs:
            sub_dirs.sort(key=lambda t: t[0])
            queue.extend(sub_dirs)
        file_entries.sort(key=lambda t: t[0])

        for fname, fpath_str in file_entries:
            scanned += 1
            if scanned > MAX_WALK_ENTRIES:
                truncated = True
                break
            rel = f"{rel_prefix}{fname}" if rel_prefix else fname
            dot = fname.rfind(".")
            ext = fname[dot:].lower() if dot > 0 else ""

            if ext in CONFIG_FORMAT_EXTS:
                config_formats.add(ext[1:])
            mapped = EXT_MARKERS.get(ext)
            if mapped is not None:
                if mapped == "hdl_or_v":
                    saw_v_ext = True
                elif mapped == "smalltalk_or_plc":
                    eco_m = "iec61131_st" if plc_hint else "smalltalk"
                    ecosystems.add(eco_m)
                    if not dir_in_contrib:
                        primary_ecosystems.add(eco_m)
                else:
                    ecosystems.add(mapped)
                    if not dir_in_contrib:
                        primary_ecosystems.add(mapped)
                ext_counts[ext] = ext_counts.get(ext, 0) + 1

            hit_exact = EXACT_MARKER_MAP.get(fname)
            hit_ext = EXT_ECO_MARKER_MAP.get(ext) if ext else None
            if hit_exact is not None or hit_ext is not None:
                hits = (hit_exact or ()) + (hit_ext or ())
                for eco in hits:
                    if eco == "brightscript" and fname == "manifest":
                        if "brightscript" not in ecosystems and content_probes < MAX_CONTENT_PROBES:
                            content_probes += 1
                            try:
                                with open(fpath_str, "r", encoding="utf-8", errors="ignore") as fh:
                                    head = fh.read(512)
                                if "bs_const" in head or "ui_resolutions" in head:
                                    ecosystems.add("brightscript")
                                    if not dir_in_contrib:
                                        primary_ecosystems.add("brightscript")
                            except OSError:
                                pass
                        continue
                    ecosystems.add(eco)
                    if not dir_in_contrib:
                        primary_ecosystems.add(eco)
                    if len(configs_found) < 96 and rel not in configs_seen:
                        configs_seen.add(rel)
                        configs_found.append(rel)

            if fname == "build.rs":
                opaque_triggers.add("rust_build_rs_implicit_inputs")
            elif fname in ("build.gradle", "build.gradle.kts"):
                opaque_triggers.add("gradle_imperative_config")
            elif ext == ".tsbuildinfo":
                opaque_triggers.add("tsbuildinfo_branch_desync")
            elif ext == ".svh":
                opaque_triggers.add("hdl_global_macro_header")
            elif fname in ("Kbuild", "Kconfig"):
                opaque_triggers.add("kernel_kbuild_freestanding")
            elif fname == "build.zig":
                opaque_triggers.add("zig_comptime_build_script")
            elif ext == ".go" and "go_cgo_opaque_c_dep" not in opaque_triggers and content_probes < MAX_CONTENT_PROBES:
                content_probes += 1
                try:
                    with open(fpath_str, "r", encoding="utf-8", errors="ignore") as fh:
                        head = fh.read(2048)
                    if "#cgo" in head or 'import "C"' in head:
                        opaque_triggers.add("go_cgo_opaque_c_dep")
                except OSError:
                    pass
            elif ext == ".rs" and "rust_proc_macro_opaque" not in opaque_triggers and content_probes < MAX_CONTENT_PROBES:
                content_probes += 1
                try:
                    with open(fpath_str, "r", encoding="utf-8", errors="ignore") as fh:
                        head = fh.read(2048)
                    if "#[proc_macro" in head:
                        opaque_triggers.add("rust_proc_macro_opaque")
                except OSError:
                    pass
        if truncated:
            break

    if saw_v_ext:
        resolved = "vlang" if ("vlang" in ecosystems and "hdl" not in ecosystems) else "hdl"
        ecosystems.add(resolved)
        primary_ecosystems.add(resolved)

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

    for eco in sorted(primary_ecosystems):
        plan = ECOSYSTEM_CHECK_PLAN.get(eco)
        if plan:
            t0_cmd, t2_cmd = plan
            if t0_cmd not in tier0_checks:
                tier0_checks.append(t0_cmd)
            if t2_cmd not in tier2_release:
                tier2_release.append(t2_cmd)

    return {
        "schema": "bloodv2.nexus-workspace.v3",
        "project_name": root.name,
        "target_os": plat,
        "ecosystems": sorted(ecosystems),
        "primary_ecosystems": sorted(primary_ecosystems),
        "contrib_ecosystems": sorted(ecosystems - primary_ecosystems),
        "config_formats": sorted(config_formats),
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
    """Write opt-in one-command starter workspace config files (zero auto-execution)."""
    out_norm = Path(normalize_drive_root(out_dir))
    refuse_if_symlink(out_norm, "out_dir")
    out_norm.mkdir(parents=True, exist_ok=True)
    out_dir = out_norm
    written: list[str] = []

    (out_dir / "nexus-workspace.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    written.append("nexus-workspace.json")

    ps_lines = [
        "# Generated opt-in Route C dev-check script (CCR-2/CCR-6: never auto-executed).",
        f"# Project: {cfg['project_name']} | Primary: {', '.join(cfg['primary_ecosystems']) or 'none'}",
        "$ErrorActionPreference = 'Stop'",
        "Write-Host '== Opt-in setup steps (review manually before running) =='",
        *[f"# {s}" for s in cfg["opt_in_setup_steps"]],
        "Write-Host '== Tier-0 inner-loop checks (review & uncomment as needed) =='",
        *[f"# {c}" for c in cfg["tier0_inner_checks"]],
    ]
    (out_dir / "dev-check.ps1").write_text("\n".join(ps_lines) + "\n", encoding="utf-8")
    written.append("dev-check.ps1")

    sh_lines = [
        "#!/usr/bin/env sh",
        "# Generated opt-in Route C dev-check script (CCR-2/CCR-6: never auto-executed).",
        f"# Project: {cfg['project_name']} | Primary: {', '.join(cfg['primary_ecosystems']) or 'none'}",
        "set -eu",
        *[f"# {s}" for s in cfg["opt_in_setup_steps"]],
        *[f"# {c}" for c in cfg["tier0_inner_checks"]],
    ]
    (out_dir / "dev-check.sh").write_text("\n".join(sh_lines) + "\n", encoding="utf-8")
    written.append("dev-check.sh")

    if not cfg["env_state"].get("editorconfig_present"):
        (out_dir / ".nexus-editorconfig").write_text(
            "root = true\n\n[*]\ncharset = utf-8\nend_of_line = lf\ninsert_final_newline = true\nindent_style = space\nindent_size = 2\n\n[*.{rs,py,go,c,cpp,h,hpp,cs,java,bv2}]\nindent_size = 4\n",
            encoding="utf-8",
        )
        written.append(".nexus-editorconfig")

    vscode_dir = out_dir / ".vscode"
    vscode_dir.mkdir(exist_ok=True)
    tasks = {
        "version": "2.0.0",
        "tasks": [
            {
                "label": f"NEXUS Tier-0: {cfg['project_name']}",
                "type": "shell",
                "command": "pwsh" if cfg["target_os"].startswith("win") else "sh",
                "args": ["-File", "${workspaceFolder}/dev-check.ps1"] if cfg["target_os"].startswith("win") else ["${workspaceFolder}/dev-check.sh"],
                "problemMatcher": [],
            }
        ],
    }
    (vscode_dir / "tasks.nexus.json").write_text(json.dumps(tasks, indent=2) + "\n", encoding="utf-8")
    written.append(".vscode/tasks.nexus.json")

    if "js_ts" in cfg["primary_ecosystems"] and not cfg["env_state"].get("tsconfig_present"):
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
        (out_dir / ".nexus-tsconfig-snippet.json").write_text(json.dumps(ts_snip, indent=2) + "\n", encoding="utf-8")
        written.append(".nexus-tsconfig-snippet.json")

    if ("c_cpp" in cfg["primary_ecosystems"] or "cuda" in cfg["primary_ecosystems"]) and not cfg["env_state"].get("clangd_present"):
        (out_dir / ".nexus-clangd.yaml").write_text(
            "CompileFlags:\n  CompilationDatabase: .\n  Add: [-Wall, -Wextra]\nDiagnostics:\n  UnusedIncludes: Strict\n",
            encoding="utf-8",
        )
        written.append(".nexus-clangd.yaml")

    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Auto-detect workspace ecosystems and emit starter config bundle")
    ap.add_argument("repo_dir", type=Path)
    ap.add_argument("--out", type=Path, default=None, help="Optional path to write nexus-workspace.json")
    ap.add_argument("--emit-configs", type=Path, default=None, help="Optional directory for opt-in starter config bundle")
    ap.add_argument("--os", dest="target_os", default=None)
    args = ap.parse_args(argv)
    cfg = detect_workspace(args.repo_dir, target_os=args.target_os)
    if args.emit_configs is not None:
        files = emit_starter_bundle(cfg, args.emit_configs)
        print(json.dumps({"ok": True, "emitted_dir": str(args.emit_configs), "files": files, "primary_ecosystems": cfg["primary_ecosystems"]}, indent=2))
        return 0
    text = json.dumps(cfg, indent=2) + "\n"
    if args.out is not None:
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
