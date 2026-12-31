# BloodV2 — Enterprise & Production Validation Plan

**Status:** Draft v1.0 (`2026-12-31`)  
**Scope:** `BV2-IR v1` (`schemas/bv2-ir-v1.schema.json`), `.bv2` subset parser (`tools/bv2emit/bv2parse.py`), polyglot emitter (`tools/bv2emit/bv2emit.py`), living edition drift checker (`tools/bv2emit/edition_drift.py`), and all current + future language tracks (`Track A` through `Track F`).

> **Honesty Rule:** Every status claim below reflects verified empirical results in this repository at commit `7b2a8ca`+. Targets are **never** marked `production-certified` until every gate in §2 passes inside CI with attached SHA-256 receipts and provenance. Currently **0 targets are `production-certified`**.

---

## 1. Maturity Promotion Gate

Every backend target moves strictly monotonically along four stages. Regression in any lower-stage gate automatically demotes the target until repaired.

| Stage | Label | Required Binary Exit Criteria |
|---|---|---|
| **0** | `planned` | Listed in `docs/BLOODV2-MASTER-PLAN.md` with target family, edition track, and owner scope. No emitter code or placeholder stubs. |
| **1** | `prototype` | Deterministic emitter exists in `tools/bv2emit/` (or future Rust/Blood compiler backend), passes `validate_ir`, keyword escaping, and negative/fuzz suites (`test_fuzz_negative.py`), **or** syntax emission exists without host-compiler execution. |
| **2** | `verified-roundtrip` | Compiles cleanly with a real pinned compiler (or freestanding `-ffreestanding -nostdlib` / `#![no_std]` library check for OS targets) and produces **exact differential stdout/outcome parity** against the canonical reference oracle across all corpus examples (`math_guard`, `kernel_mmio_guard`, `rs_shard_guard`, `asym_uplink_guard`, plus keyword-collision vectors). |
| **3** | `production-certified` | **All** of the following pass in hermetic CI: (a) Stage 2 differential oracle across **current + next** pinned editions with **zero warnings (`-Werror` / `-D warnings`)**; (b) `requires`-violation trap parity (exit code / exception / `Bv2Outcome { code: -2, value: 0 }`); (c) deterministic seeded negative/fuzz suite + continuous coverage-guided fuzzing (`>= 10M` executions, 0 crashes/hangs); (d) memory-safety / formal verification suite (ASan/UBSan/MSan, Miri, Kani/CBMC, or QEMU+OVMF/Renode inside `CCR-6` sandbox as applicable); (e) **two-build SHA-256 bit-identity**; (f) **SLSA Level 3** provenance attestation + **SPDX 3.0 / CycloneDX SBOM** + license compliance gate; (g) human security review on any one-way-door backend or runtime change. |

---

## 2. Honest Current Coverage Matrix

> **Doc-Drift Note:** `docs/BLOODV2-MASTER-PLAN.md` and `docs/bv2-llms.txt` still reference `7 hosted + 2 OS` (`11 targets`) from prior to commit `7b2a8ca`, which added the C++20 emitter (`cpp`). The ground truth in `tools/bv2emit/bv2emit.py` is **12 emitted targets** (`8 hosted + 2 freestanding OS + 2 syntax-emitted`). `profiles/editions-v1.json` currently runs **14 pinned edition checks per input** (`c`, `c_freestanding`, `rust`, `rust_nostd`, `java`).

| Target ID | Track | Category | Current Stage | Live Host Compiler Verified | Strict Warning Flags Today | Pinned in `editions-v1.json` | Production-Certified |
|---|---|---|---|---|---|---|---|
| `python` | B1 | Hosted | `verified-roundtrip` | Yes (`python`) | N/A (add `mypy --strict` / `ruff`) | No | **No** |
| `ts` | B1 | Hosted | `verified-roundtrip` | Yes (`node` 24+ strip-types) | N/A (add `tsc --strict --noEmit`) | No | **No** |
| `go` | B1 | Hosted | `verified-roundtrip` | Yes (`go run`) | N/A (add `go vet` / `staticcheck`) | No | **No** |
| `c` | B1 | Hosted | `verified-roundtrip` | Yes (`clang`/`gcc`) | `-Wall -Wextra -Wpedantic` (missing `-Werror` in `editions-v1.json`) | Yes (`c99`, `c11`, `c17`, `c23`) | **No** |
| `cpp` | B1 | Hosted | `verified-roundtrip` | Yes (`clang++`/`g++`) | `-std=c++20 -Wall -Wextra -Wpedantic -Werror` (in `test_bv2emit.py`) | No | **No** |
| `rust` | B1 | Hosted | `verified-roundtrip` | Yes (`rustc`) | `-D warnings` (in `editions-v1.json`) | Yes (`2021`, `2024`) | **No** |
| `java` | B1 | Hosted | `verified-roundtrip` | Yes (`javac`/`java`) | `-Xlint:all -Werror` | Yes (`17`, `21`, `25`) | **No** |
| `csharp` | B1 | Hosted | `verified-roundtrip` | Yes (`dotnet` 10+ if installed) | Default (add `-warnaserror`) | No | **No** |
| `c_freestanding` | A / B1 | Freestanding OS | `verified-roundtrip` | Yes (`clang`/`gcc -ffreestanding -nostdlib -c`) | `-Wall -Wextra` (missing `-Wpedantic -Werror`) | Yes (`c11`, `c17`, `c23`) | **No** |
| `rust_nostd` | A / B1 | Freestanding OS | `verified-roundtrip` | Yes (`rustc --crate-type=lib #![no_std]`) | `-D warnings` | Yes (`2021`, `2024`) | **No** |
| `zig` | B2 | Syntax-emitted | `prototype` | No (compiler check pending) | Pending | No | **No** |
| `wgsl` | C | Syntax-emitted | `prototype` | No (`naga`/Tint validation pending; `i32` narrowing; `requires` commented) | Pending | No | **No** |
| Tracks B2–F (100+ langs) | B2, C, D, E, F | Cataloged | `planned` | No | Pending | No | **No** |

**Summary Counts:** `8` hosted `verified-roundtrip`, `2` freestanding OS `verified-roundtrip`, `2` syntax-emitted `prototype`, `14/14` pinned edition drift checks passing per corpus input in `profiles/editions-v1.json`, **`0` `production-certified`**.

---

## 3. Differential Output Oracle (All 12 Current + Future Tracks B2–F)

Every `verified-roundtrip` and `production-certified` target must agree identically with a **canonical arbitrary-precision pure evaluator** implemented directly over `BV2-IR v1` (no target-language code generation):

1. **Positive Output Parity:**
   - All corpus fixtures (`math_guard.bv2.json`, `kernel_mmio_guard.bv2`, `rs_shard_guard.bv2`, `asym_uplink_guard.bv2`) and seeded random pure ASTs must emit the exact canonical integer value on `stdout` (hosted), return `out_val` with status `0` (`c_freestanding`), or return `Bv2Outcome { code: 0, value }` (`rust_nostd`).
   - Future **Track B2–F** backends join the exact same harness: each target registers an adapter `(compile_cmd, run_cmd, parse_outcome)` inside a `CCR-6` sandbox image.
2. **Negative Precondition (`requires`) Parity:**
   - For every `requires` clause in a module, generate boundary-violating inputs (`limit - 1`, `limit`, `limit + 1`, negative values, zero divisors once division lands).
   - Hosted targets must fail closed with non-zero exit status (Python `ValueError`, TS `Error`, Go `panic`, C `exit(1)`, C++ `std::invalid_argument`, Rust `panic!`, Java `IllegalArgumentException`, C# `ArgumentOutOfRangeException`).
   - Freestanding OS targets must return error code `-2` without dereferencing invalid pointers or trapping (`c_freestanding` also checks `out_val == NULL` → `-1`; `rust_nostd` returns `Bv2Outcome { code: -2, value: 0 }`).
   - **Required fix for `wgsl`:** replace commented `// requires:` lines with active guard/branch semantics (or explicit capability flag rejecting guarded modules) before promotion beyond `prototype`.
3. **Bit-Width & Overflow Parity (`CWE-190`):**
   - Current safe literal range is `|n| <= 2^52`, yet intermediate `mul`/`add`/`sub` expressions can exceed signed `i64` (UB in C/C++, wrapping in Rust release/Go/Java/C#, arbitrary-precision in Python/TS BigInt) or signed `i32` in `wgsl`.
   - Before `production-certified`, specify explicit overflow semantics in `BV2-IR v1` (checked trapping vs wrapping vs saturating) and add differential boundary tests around `INT32_MAX`/`INT64_MAX`.
4. **Determinism / Emit Stability:**
   - Calling `emit(doc, lang)` twice with identical IR must yield identical bytes and identical SHA-256 across OSes (LF line endings, sorted/deterministic iteration order, zero timestamps/PIDs/randomness).
5. **Keyword Collision Equivalence:**
   - Every target keyword (including `base`, `class`, `concept`, `type`, `func`, `def`, `match`, plus full `TARGET_KEYWORDS[lang]` union) used as a parameter/variable must compile and yield identical oracle output after deterministic `bv2_<kw>` mangling.

---

## 4. Pinned Compiler Editions & Zero-Warning Strict Flags

Each target backend must track **both** the **current stable** edition and the **next preview/upcoming** edition in `profiles/editions-v1.json` (expanded to `editions-v2.json` as targets are onboarded), failing CI loudly when upstream spec changes alter semantics or trigger new diagnostics.

| Target | Pinned Editions (Current + Next) | Mandatory Zero-Warning Strict Flags |
|---|---|---|
| `c` | `c99`, `c11`, `c17`, `c23`, **`c2y` (next)** | `-Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion -Wshadow` |
| `c_freestanding` | `c11`, `c17`, `c23`, **`c2y` (next)** | `-ffreestanding -nostdlib -Wall -Wextra -Wpedantic -Werror -c` |
| `cpp` | `c++20`, `c++23`, **`c++26` (next)** | `-Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow` |
| `rust` | `2021`, `2024`, **`2027` (next when stabilized)** | `-D warnings -D clippy::all` (plus `rustc --edition=...`) |
| `rust_nostd` | `2021`, `2024`, **`2027` (next)** | `--crate-type=lib --emit=metadata -D warnings` + `target` cross-check (`x86_64-unknown-none`, `aarch64-unknown-none`, `riscv64gc-unknown-none-elf`) |
| `java` | `17` LTS, `21` LTS, `25` LTS, **next GA** | `--release <N> -Xlint:all -Werror` |
| `csharp` | `.NET 10` LTS, **next `.NET` STS/LTS** | `-warnaserror` / `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` + nullable enabled |
| `go` | `1.24`, `1.25`/`1.26` (**current + next**) | `go vet ./...` + `staticcheck` (zero findings) |
| `ts` | TS `5.x`, TS `6.x` (**current + next**) on Node 24+ | `tsc --strict --noEmit --noUnusedLocals --noUnusedParameters` |
| `python` | `3.12`, `3.13`, **`3.14`+ (next)** | `python -W error` + `mypy --strict` + `ruff check` |
| `zig` | `0.14`, **`0.15`+ (next)** | `zig build-lib -fno-emit-bin` / `zig test` zero warnings |
| `wgsl` | WebGPU Core 1.0, **next spec** | `naga --validate` / `tint --validate` zero warnings |
| Future Tracks B2–F | Pinned `(compiler_version_range, edition)` per backend manifest | Language-equivalent strict warnings-as-errors flag |

---

## 5. Deterministic Fuzzing & Negative-Security Gates

### 5.1 Baseline Deterministic Suite (Live Now)

`tools/bv2emit/test_fuzz_negative.py` (seed `random.Random(20261231)`, **120+ cases**) runs with zero external dependencies under `python -m unittest discover -s tools\bv2emit -v` and enforces fail-closed behavior across:

- **`CWE-78` (OS Command Injection) & `CWE-94` (Code Injection):** shell metacharacters, command substitution (`$(...)`, backticks), quotes, semicolons, newlines, CRLF, null bytes, SQL/JS/HTML payloads, and non-ASCII homoglyphs in `module`, `fn.name`, `param.name`, `var.name`, `entry.function`, `mmio.name`, and raw `.bv2` source.
- **`CWE-400` (Uncontrolled Resource Consumption / DoS):** expression nesting depth `> 32` in both `validate_ir` (`add`/`sub`/`mul` ASTs up to depth 64) and `parse_bv2` (nested parentheses), function count `> 64`, param count `> 16`, MMIO region count `> 16`.
- **Capability Fail-Closed (`needs`):** non-empty `needs` (`["net.http"]`, `["fs.read"]`, `["os.mmio"]`, etc.), wrong types for `needs`/`fails`.
- **Identifier & Bounds Validation:** uppercase, leading digit/underscore, hyphens, dots, whitespace, empty strings, out-of-range integers (`±(2^52 + 1)`, `±2^63`, `±2^128`), floats, strings, `None`, and Python booleans (`True`/`False` masquerading as `int`).
- **OS / MMIO Metadata Safety:** invalid `profile` / `abi`, negative `mmio.base`, `size_bytes` outside `1..1 GiB`, invalid `access` outside `{ro, wo, rw}`, duplicate region names, missing/unknown `.bv2` `#[mmio(...)]` keys, unknown attributes (`#[unsafe_asm]`).
- **Structural & Arity Contracts:** schema mismatches, duplicate functions/params, wrong `entry.function`, `entry.args` arity mismatches, non-`i64` types, invalid `requires.op`, unsupported `expr.kind` (`div`, `call`, `raw`, `exec`), unbound variable references.
- **Keyword Collisions:** deterministic mangling across all 12 targets for `base`, `class`, `concept`, `type`, `func`, `def`, `match` (and additional reserved words from `TARGET_KEYWORDS`).
- **Seeded Mutation & Property Fuzzing:** randomized malformed IR dicts, randomized malformed `.bv2` strings, and randomized valid pure-arithmetic ASTs checking deterministic emission SHA-256 across all 12 targets.

### 5.2 Continuous Coverage-Guided Fuzzing & Upstream Reuse (Planned Gate for Stage 3)

| Layer | Tooling | Promotion Threshold |
|---|---|---|
| Existing BloodV2 compiler fuzzer | `tools/diff-fuzz` + `tools/mutants` | 0 differential mismatches; mutation score threshold recorded per release |
| `bv2parse` / `bv2emit` grammar fuzzer | `atheris` / `libFuzzer` / `AFL++` (or Rust `cargo-fuzz` post-port) + `hypothesis` | `>= 10M` executions per parser/IR entry point, 0 crashes, 0 OOMs, 0 `RecursionError`, 0 unhandled `AttributeError`/`KeyError` |
| Static security & secret scanning | `bandit` / `ruff S` (Python tools), `cargo-audit` / `cargo-deny`, `gosec`, CodeQL, `gitleaks` | 0 high/critical unresolved findings |
| Constant-time & crypto vectors (upstream Blood crates) | Existing `.github/workflows/crypto-binsec.yml`, `crypto-ctgrind.yml`, `crypto-limbo.yml`, `crypto-wycheproof.yml`, `tools/ctgrind`, `tools/wycheproof` | Pass on all crypto-adjacent changes |

---

## 6. Memory-Safety, Formal & OS/Kernel Verification (`CCR-6` Hermetic Sandboxes)

All execution of generated binaries, untrusted third-party toolchains, and OS/kernel images **must** execute inside a hermetic sandbox (`CCR-6`: WASI Component Model, rootless Bubblewrap on Linux, Podman/OCI toolchain images, Windows Job Objects / AppContainer, or Firecracker/QEMU microVMs). **Never** execute untrusted generated code or load generated kernel modules directly on the host OS.

| Verification Domain | Required Tools / Harnesses | Applicable Targets | Pass Criteria |
|---|---|---|---|
| **C / C++ Memory & UB Safety** | Clang/GCC **ASan** (`-fsanitize=address`), **UBSan** (`-fsanitize=undefined`), **MSan** (`-fsanitize=memory`, Linux Clang), **TSan** (once concurrency lands) | `c`, `cpp`, Track B2 C-ABI targets | Zero sanitizer findings across corpus + fuzz replay + boundary values |
| **Rust Safety & `#![no_std]` Soundness** | **Miri** (`cargo +nightly miri test`), `cargo check --target ...`, ABI proof harness (extends `tools/verify/windows-abi`) | `rust`, `rust_nostd`, `core`-only drivers | Zero UB, zero provenance/aliasing violations, zero uninit reads |
| **Bounded Model Checking & Contracts** | **Kani** (Rust), **CBMC** (C / `c_freestanding`), optional **Z3 / Lean 4 / Dafny** discharge for `requires`/`ensures` | `c_freestanding`, `rust_nostd`, safety-critical `bv2` modules | 100% assertion & arithmetic-overflow proofs discharged (or explicit bounded unwind justification logged) |
| **Bootloader, Bare-Metal & RTOS** | **QEMU + OVMF** (x86-64 / ARM64 / RISC-V), **Renode** (MCU/STM32/RP2040/ESP32-C3), `objdump`/`readelf` section & symbol checks | `c_freestanding`, `rust_nostd`, Track A ASM/linker scripts | Clean boot to deterministic serial/exit sentinel; zero forbidden host imports; expected `.text.boot`/`.bss`/alignment |
| **Kernel Modules, eBPF & Drivers** | **Linux KUnit**, **Sparse**, **Coccinelle**, `bpftool prog load` verifier (inside isolated VM only!), Windows Driver Verifier (isolated VM) | Track A kernel/eBPF/driver outputs | Zero verifier rejections, zero lockdep/KASAN/KFENCE hits |
| **Shader / GPU Targets** | `naga`, `tint`, `spirv-val`, headless SwiftShader / Warp diff-check | `wgsl`, future HLSL/GLSL/MSL/SPIR-V | Zero validation errors; exact numerical parity across test workgroups |

---

## 7. Reproducible Builds, Provenance & Supply-Chain Governance

1. **Bit-Identical Reproducible Builds (SHA-256):**
   - Pin compiler versions/digests, container image SHA-256 digests (`@sha256:...`), flags, and `SOURCE_DATE_EPOCH`.
   - Rebuild every emitted artifact and compiled binary twice on clean independent workers (different clock, hostname, build path via `-ffile-prefix-map` / `--remap-path-prefix`).
   - Emit deterministic receipt (`bloodv2.drift_receipt.v1` extended with `input_sha256`, `emitter_sha256`, `compiler_digest`, `artifact_sha256`, `repro_match: true`).
2. **SLSA Level 3 Provenance:**
   - All release and certification builds run on ephemeral, isolated, non-interactive CI runners with no developer write access to build steps.
   - Sign artifacts and in-toto provenance predicates via keyless **Sigstore / Cosign** (or org KMS) and verify provenance before promoting any target to `production-certified`.
3. **SBOM & License Compliance:**
   - Generate **SPDX 3.0** and **CycloneDX** SBOMs for both the compiler toolchain and bundled runtime stubs.
   - Automated license check enforcing compatibility with:
     - `upstream-blood` (`anomalyco/blood`, **MIT**) — preserve `LICENSE` & `THIRD-PARTY-NOTICES.md`.
     - `upstream-ftlc` (`rysana-os/ftlc`, **MIT + runtime exception**) — preserve notices verbatim and LLVM/Arm **Apache-2.0-with-LLVM-exception** notices; **never** reuse trademarked `"FTLC"` branding.
     - Zero viral/copyleft (`GPL`/`AGPL`) linkage into MIT/Apache compiler crates or emitted runtimes (arm's-length CLI isolation only if ever invoked).
   - Always inspect `blood lint --fix` diffs per `anomalyco/blood#4980`.

---

## 8. Known Hardening Gaps Before First `production-certified` Target

Empirical audit of `tools/bv2emit/` (`7b2a8ca`) surfaced concrete gaps to close in the next batched PR:

1. **Trailing-newline regex edge case (`bv2emit.py` / `bv2parse.py`):** `IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*$")` uses Python's `$`, which matches before a trailing `\n` — verified empirically (`validate_ir` accepts `module = "abc\n"`). Fix by switching to `\Z` (or `IDENT_RE.fullmatch(...)`).
2. **Unhandled `AttributeError` on non-object list elements (`bv2emit.py`):** `validate_ir` calls `fn.get("name")` before verifying `isinstance(fn, dict)` (verified empirically: `functions: ["not_a_dict"]` raises `AttributeError` instead of `ValueError`). Add `isinstance(..., dict)` guards on `functions[]`, `params[]`, and `requires[]`.
3. **Keyword mangling scope (`bv2emit.py`):** `_mangle_var` protects `param` and `var` identifiers, not `module` or `function` names (e.g., a function named `class`, `func`, `def`, or `match` can collide with target syntax).
4. **MMIO address overflow / `u64` bound (`bv2emit.py` / `bv2parse.py`):** `mmio.base` allows arbitrarily large non-negative integers (`base >= 0`) with no `u64` cap or `base + size_bytes <= 2^64` wraparound check; `bv2parse.parse_int` also defers `2^52` bounds checks on `entry` args to `validate_ir`.
5. **Missing strict flags & editions in `profiles/editions-v1.json`:** add `-Werror` (and `-Wpedantic` on `c_freestanding`), add `cpp` (`c++20`/`c++23`/`c++26`), `go`, `ts`, `python`, `csharp`, `zig`, `wgsl`, and next-edition flags (`c2y`).
6. **`wgsl` guard & width semantics:** `requires` clauses are currently emitted as comments only, and `i32` narrows `i64` inputs without explicit range proof or error return.
7. **Doc synchronization:** update `docs/BLOODV2-MASTER-PLAN.md` and `docs/bv2-llms.txt` to reflect `cpp` (`8 hosted + 2 OS + 2 syntax = 12 targets`).
8. **Missing CI enforcement:** wire `test_fuzz_negative.py`, `edition_drift.py`, ASan/UBSan, Miri, Kani/CBMC, QEMU+OVMF, `CCR-6` sandboxes, two-build reproducibility, SLSA L3, and SPDX SBOM generation into batched GitHub Actions workflows (respecting repo CI batching budgets).

---

## 9. Phased Execution Roadmap

1. **Phase A (Validation Foundation — this PR):** Publish this plan (`docs/ENTERPRISE-VALIDATION-PLAN.md`) and deterministic negative/fuzz suite (`tools/bv2emit/test_fuzz_negative.py`).
2. **Phase B (Hardening Batch):** Close Gaps #1–#7 in one batched PR (`\Z`/`fullmatch`, dict type guards, fn/module keyword escaping, `u64` MMIO wraparound check, `i64` overflow policy, `editions-v2.json` with `-Werror` + `cpp`/dynamic targets, doc sync).
3. **Phase C (Sanitizers, Formal & `CCR-6` Sandbox Batch):** Add Podman/Bubblewrap/Job-Object runners, ASan/UBSan/MSan, Miri, CBMC/Kani, `zig` + `naga`/`tint` verification, and QEMU+OVMF boot test for `c_freestanding` / `rust_nostd`.
4. **Phase D (Reproducibility & SLSA L3 Supply Chain):** Two-build bit-identity checks, Sigstore/in-toto attestations, SPDX 3.0 SBOM, license gate, and promotion of first eligible targets from `verified-roundtrip` to `production-certified`.
