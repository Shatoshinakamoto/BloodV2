# BloodV2 — Universal Effect-Bounded IR & Polyglot Compiler Master Plan

`BloodV2` is a **public fork of [`anomalyco/blood`](https://github.com/anomalyco/blood) (MIT)** paired with our sibling fast-check polyglot compiler fork **[`Shatoshinakamoto/nexus-polycc`](https://github.com/Shatoshinakamoto/nexus-polycc)** (public fork of [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc), MIT + runtime exception — renamed to respect Rysana, Inc.'s trademark on `"FTLC"`).

**Goal:** Give LLMs and developers **one fast, compact, effect-bounded authoring language & IR (`BV2-IR v1`)** with lexical ownership, `needs`/`fails`/`provide` capability bounds, and `requires`/`ensures` formal invariants that lowers cleanly into **every major programming language category** — **full Operating Systems & kernels**, **systems & apps**, **web & cloud**, **game engines & GPU shaders**, **AI/ML & data**, **formal proofs**, **HDL/hardware**, and **legacy/historical ecosystems** — while keeping **100% native compiler verification** and tracking live spec/version evolution.

> **Honesty Rule:** Every language target carries an explicit empirical status (`verified-roundtrip` | `prototype` | `ir-mapped` | `planned`). Unbuilt targets are never claimed functional.

---

## 1. Architecture & Dual-Compiler Loop

```text
BloodV2 Source (.blood / .bv2)   [edition-pinned + needs/fails/provide + requires/ensures]
   │
   ▼
Single-Process Fast Front-End (<250 ms inner check target; Blood semantics + polycc-style caching)
   │
   ▼
BV2-IR v1 (+ edition/ABI/no_std/target-island extensions)
   │
   ├── Track A — OS, Kernel, Firmware & Bare-Metal (FIRST-CLASS PILLAR!)
   ├── Track B — Core Systems, Desktop, Mobile, Web & Cloud (8 hosted verified in tools/bv2emit/)
   ├── Track C — Game Dev, 3D Blueprints, GPU Shaders & Compute Kernels
   ├── Track D — Functional, Scientific, Data, Smart Contracts & Formal Proofs
   ├── Track E — Hardware Description (HDL), Assembly & Intermediate Representations
   └── Track F — Legacy, Historical, Shell, Config/IaC & Markup Interop
   │
   ▼
Native Host Compiler + Differential Test Gate
   (rustc / clang / gcc / msvc / go / node-ts / python / ld / qemu / verilator / ...)
```

---

## 2. First-Class Track A: Operating System, Kernel, Firmware & Driver Development

BloodV2 explicitly supports **OS/kernel developers** — not just app/game developers — via explicit `no_std` / `freestanding` / `ring0` attributes and typed `extern_target(...)` islands:

| OS Layer | Required Primitives in `BV2-IR` | Native Emission Targets | Verification Harness |
|---|---|---|---|
| **Bootloaders & Early Init** | Entry symbols (`_start`, `efi_main`), linker sections (`.text.boot`, `.bss`), alignment, Multiboot2 / Limine / UEFI headers | Freestanding C23, Rust `no_std`, x86-64 / ARM64 / RISC-V ASM, `.ld` linker scripts | QEMU + OVMF + `objdump`/`readelf` |
| **Memory & Virtualization** | Volatile MMIO reads/writes (`mmio_read/write`), atomic ordering (`Relaxed/Acquire/Release/SeqCst`), page-table bitfields, custom bump/slab/buddy allocators (`no_heap`) | Rust `core`, C11/C23, Zig, Hare | Miri / ASan / UBSan / QEMU |
| **Interrupts, Traps & Concurrency** | ISR ABI wrappers, spinlocks, RCU/lock-free primitives, CPU barriers/fences, per-CPU storage, `#[repr(C, packed)]` | x86-64/ARM64/RISC-V ASM + C/Rust | QEMU SMP + Loom/Kani |
| **Kernel Modules & Patches** | Linux `Kconfig`/`Makefile`/Rust-for-Linux wrappers, Windows **WDM/KMDF/UMDF**, macOS **XNU DriverKit**, BSD modules, **eBPF/BPF** verifiers | Linux C11/Rust, Windows C/C++, eBPF bytecode | `clang`/`gcc`/`bpftool`/KUnit (inside VM, `CCR-6`!) |
| **Microkernels & RTOS** | Capability tables, IPC endpoints, **seL4 / Zircon / Redox / Zephyr / FreeRTOS / Embassy**, bare-metal MCUs (STM32, ESP32-C3, RP2040/RP2350) | C99/C11, Rust `no_std`, Ada/SPARK | QEMU / Renode / hardware-in-loop |
| **Drivers & Hardware Buses** | DMA ring buffers, PCIe/BAR mapping, NVMe, VirtIO, USB, HID, DRM/KMS GPU, NIC/DPDK | C23, Rust `no_std`, Zig | QEMU VirtIO + Coccinelle/Sparse |

---

## 3. Comprehensive Language Catalog (Modern, Versioned, Specialized & Legacy)

| Track | Status | Languages & Living Version Tracks |
|---|---|---|
| **B1 — Verified v0.2 (`tools/bv2emit/`, 20 targets)** | **`verified-roundtrip`** | **17 live host-verified:** **Python** (`3.10`–`3.14+`), **TypeScript** (`5.x`/`6.x`, Node 24+), **Go** (`1.22`–`1.26+`), **C** (`C17`/`C23`, `clang`+`gcc`), **C++** (`17`/`20`/`23`/`26`, `clang++`+`g++`, `-Werror`), **Rust** (`2021`/`2024`), **Java** (`javac`/`java` 25 LTS), **C# / .NET** (`.NET 10` file-based run), **SQL** (`SQLite3` live), **PowerShell** (`.ps1` live), **POSIX `sh`** (`sh -n` + live), **AWK** (`gawk` live), **GLSL 450** (`glslangValidator` + `spirv-val` SPIR-V), **LLVM IR** (`llvm-as` `.ll → .bc`), **x86-64 SysV64 ASM** (`as --64` `.s → .o`), plus **2 bare-metal OS:** `c_freestanding` (`-ffreestanding -nostdlib`), `rust_nostd` (`#![no_std]` `#[repr(C)] Bv2Outcome`); **3 syntax-emitted:** `zig`, `wgsl`, `wat`; plus `.bv2` subset parser (`bv2parse.py`) & `25` cross-compiler editions × `10` modules (`250` checks) |
| **B2 — Modern Systems & App** | `prototype` (partial) | **C++17/C++23** (live `clang++ -Werror` probed in `polyglot_tracks_b2_d_f.py`; C++20 verified in B1; `11`/`14`/`26` pending), **Zig** (error-union pure emitter; host `zig` missing), **Kotlin**, **Swift** (`5`/`6`), **Dart**, **Objective-C / Objective-C++**, **Groovy**, **Scala**, **Mojo**, **Odin**, **Hare**, **V**, **Nim**, **Crystal**, **D**, **Austral**, **Vale**, **Carbon**, **Hylo**, **Roc**, **Blood** (upstream), **WebAssembly (`wasm32-wasip2` / GC / Component Model)** |
| **C — Game Dev, Spatial & GPU Compute** | `prototype` (partial) | **GDScript (Godot 4)**, **Unreal Engine 5 C++ (`UCLASS`/`UPROPERTY` pure wrapper stub)**, **Blueprint IR (`U39` deterministic JSON graph)** (code prototype in `tools/bv2emit/tracks_c_e_emitters.py`; host engines `godot4`/UE5 UBT missing), **WGSL** (active `requires` guard emitted in `polyglot_tracks_b2_d_f.py`; `naga`/`tint` missing on host); planned: **Verse (UEFN)**, **Unity C#**, **Lua / Luau (Roblox)**, **AngelScript**, **Squirrel**, **Wren**, **HLSL**, **GLSL**, **MSL (Metal)**, **SPIR-V**, **CUDA C++**, **HIP / ROCm**, **SYCL**, **OpenCL**, **PTX / SASS**, **TileLang**, **Triton** |
| **D — Functional, Logic, Data, Scientific & Proofs** | `prototype` (partial) | **Haskell**, **OCaml**, **Elixir** (deterministic pure arithmetic + ADT emitters in `polyglot_tracks_b2_d_f.py`; host compilers missing), **Gleam**, **Erlang**, **Clojure / ClojureScript**, **F#**, **PureScript**, **Elm**, **Idris 2**, **Agda**, **Lean 4**, **Coq / Rocq**, **Isabelle**, **F\***, **Dafny**, **Rattle**, **Julia**, **R**, **MATLAB / Octave**, **Wolfram**, **SAS**, **Stata**, **SQL** (`ANSI`, `Postgres`, `SQLite`, `DuckDB`, `MySQL`, `T-SQL`, `PL/SQL`), **GraphQL**, **Solidity**, **Vyper**, **Move**, **Cairo** |
| **E — Hardware (HDL), Low-Level & IRs** | `prototype` (partial) | **SystemVerilog / Verilog-2001** (synthesizable combinational modules), **VHDL** (combinational entity/arch `ieee.numeric_std`), **RISC-V RV64I** (shift-add mul, `ebreak` trap), **ARM64 (AAPCS64)** (`movz`/`movk`, `brk #1` trap), **x86-64 (SysV64)** (`ud2` trap; assembled live when `as --64` present) in `tools/bv2emit/tracks_c_e_emitters.py` (host `verilator`/`iverilog`/`ghdl` missing); planned: **Chisel**, **Bluespec**, **Amaranth**, **MIPS / PowerPC**, **WASM Text (`.wat`, emitted in B1/B2)**, **BPF / eBPF**, **LLVM IR** (verified in B1), **MLIR**, **QBE**, **Cranelift IR**, **CIRCT** |
| **F — Legacy, Historical, Shell, Config & Docs** | `prototype` (partial) | **Fortran** (`90` pure emitter in `polyglot_tracks_b2_d_f.py`, `gfortran` missing; `66`/`77`/`2003`/`2023` pending), **COBOL** (`COMP-3` emitter + exact Python packed-BCD round-trip helpers verified; `cobc` missing), **Pascal / Object Pascal / Delphi**, **Ada / SPARK**, **Modula-2 / Oberon / Eiffel**, **ALGOL / Simula / Smalltalk**, **APL / J / K / BQN**, **Forth / Factor**, **Prolog / Mercury / Datalog**, **Perl**, **PHP / Hack**, **Ruby**, **Tcl**, **Awk / sed**, **Bash / POSIX `sh` / Zsh / Fish / PowerShell / Batch**, **ActionScript / CoffeeScript / ABAP / Apex / RPG / Classic BASIC / VB6 / VB.NET**, **Common Lisp / Scheme / Racket / Emacs Lisp**, **PostScript / TeX / XSLT**, **Nix / HCL (Terraform) / Starlark / Jsonnet / Rego / Protobuf / Cap'n Proto / FlatBuffers / HTML / CSS / SVG / XML / JSON / YAML / TOML** |

---

## 4. Living Spec-Evolution & Version-Drift System

Languages continuously evolve (e.g., Rust 2024 → 2027, C23 → C2y, C++23 → C++26, Python 3.13 → 3.14+). Each backend manifest pins:
- `target_id` + `edition` (e.g., `rust@2024`, `c@c23`, `cpp@c++23`)
- `supported_features[]` & `deprecated_features[]`
- `compiler_version_range` + `conformance_suite_sha256`
- Automated CI matrix checking emitted code against *both* current stable and next-edition flags — failing loudly when an upstream language change alters semantics!
- **Verified Starter (`profiles/editions-v1.json` + `tools/bv2emit/edition_drift.py`):** passes **28/28** real host-compiler edition checks across `math_guard.bv2.json` and `kernel_mmio_guard.bv2` (`C99/C11/C17/C23` + freestanding `-ffreestanding -nostdlib`, `Rust 2021/2024` + `#![no_std]` `-D warnings`, `Java 17/21/25` `-Xlint:all -Werror`), plus `rs_shard_guard.bv2`, `asym_uplink_guard.bv2`, and 5 Whitepaper v5/v6 pure guards (`fair_fee_guard.bv2`, `kv_batch_intensity.bv2`, `mttdl_guard.bv2`, `root_budget_guard.bv2`, `wear_tbw_guard.bv2`; **`20/20` tests**, `1,023+` fuzz/negative checks, `CWE-93` `\Z` + non-dict hardened).

---

## 5. Deferred Track: Hermetic Polyglot Sandbox & Virtual Environments (`CCR-6`)

Compiling and differentially testing 100+ target languages safely without installing every toolchain on the host stays decoupled in the backend-neutral sandbox track: **WASI Component Model**, rootless **Bubblewrap** (Linux), **Podman/OCI** toolchain images, **Windows Job Objects / AppContainer**, and **Firecracker/QEMU microVMs** (mandatory for OS/kernel/driver targets!).

---

## 6. Upstreams & Legal Compliance

- `upstream-blood` → [`anomalyco/blood`](https://github.com/anomalyco/blood) (`dev`, **MIT**, Copyright (c) 2026 Anomaly).
- `upstream-ftlc` → [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) (`master`, **MIT + runtime exception**, Copyright (c) 2026 Rysana, Inc.; `"FTLC"` name/logo trademarked — sibling fork named **`Shatoshinakamoto/nexus-polycc`**!).
- Never execute generated code outside a sandbox (`CCR-6`, `CWE-78`, `CWE-94`). Always inspect `blood lint --fix` diffs (`anomalyco/blood#4980`).

---

## 7. Missed Languages, Domain-Specific & Industrial Families Addendum (`2026-12-31`)

Added to ensure zero notable ecosystem blind spots across embedded, networking, robotics, PLC, legacy, and research languages (all `planned` unless marked `verified-roundtrip` in Track B1):

- **Application / Multi-target / Actor / Content-addressed:** **Haxe**, **Vala**, **Unison** (content-addressed functions), **Pony** (capability-secure actors), **Red / Rebol**, **Io**, **Self**, **Icon**, **SNOBOL4**, **Chapel**, **X10**.
- **Networking, Tracing & Policy:** **P4** (programmable switches/DPUs), **BPFtrace**, **DTrace D**, **OpenSCAD** (parametric 3D CSG), **Slang** (unified GPU shaders).
- **Industrial, Robotics & Embedded Control:** **IEC 61131-3** (`Structured Text` / `Ladder Diagram` / `FBD` PLC), **LabVIEW G**, **G-code** (CNC / 3D printing), **KRL** (KUKA) / **RAPID** (ABB) / **URScript**, **VHDL-AMS** / **Verilog-A** (analog/mixed-signal IC).
- **Enterprise / Historical / Database:** **PL/I**, **REXX**, **MUMPS / M**, **Natural / ADABAS**, **Clarion**, **Clipper / Harbour**, **Visual FoxPro**, **CFML / ColdFusion**.
- **Documents, Education, Shell & Build/Installer DSLs:** **Typst**, **LilyPond**, **Logo**, **Scratch / Blockly IR**, **Nushell**, **M4**, **Make / CMake / Ninja / Meson / Bazel Starlark**, **NSIS / WiX**.

---

## 8. Enterprise & Full-Stack Production-Readiness Goals (`BV2-ENT-01..20`, Added `2027-01-01`)

Aligned with `Route C` (`BLOODV2-VS-POLYCC-ARCHITECTURE-AND-DYNAMIC-INTEROP-PLAN.md`), `ROUTE-C-RED-TEAM-ALL-LANGUAGES-PHILOSOPHY-AND-BLACK-HOLE-AUDIT.md`, and `docs/ENTERPRISE-VALIDATION-PLAN.md`. **0 targets are `production-certified` today.**

| ID | Scope & Production/Enterprise Exit Criterion | Track / Gate | Status |
|---|---|---|---|
| `BV2-ENT-01` | Close upstream `anomalyco/blood` ownership-checker unsoundness gaps (no safe code accepts UB/dangling aliases) | Safety / Security | partial (standalone `BV2-IR v2` static ownership/region/alias/rebind verifier in `ownership_alias_gate.py`; upstream Blood compiler port pending) |
| `BV2-ENT-02` | Independent security audit of pure-Blood crypto/TLS or mandatory `crypto.awslc` / external TLS termination gate | Safety / Security | partial (mandatory `crypto.awslc`/external-TLS production gate in `ownership_alias_gate.py`; third-party audit pending) |
| `BV2-ENT-03` | Promote Windows 10/11 toolchain from Experimental to Tier-1 supported (clean bootstrap + CI runner green) | Windows PC | planned |
| `BV2-ENT-04` | Add `Blood` `ui` offscreen software `wgpu`/DX12 render-target backend on Windows, Linux, and macOS (unblocked headless UI) | GUI / Windows | planned |
| `BV2-ENT-05` | Wire live Playwright/CDP adapter (`cdp_headless`) into `tools/bv2emit/gui_harness.py` + `pHash`/SSIM screenshot diff & `CCR-1` HWND check | Route C Wave 6a | partial (standalone `CCR-1` focus-free CDP adapter spec, strict loopback-only URL guard, zero-external-fetch launch argv, 8x8 dHash + structural a11y/DOM tree diff scorer & HWND check in `tools/bv2emit/cdp_headless_adapter.py`; `playwright` absent on this Windows host while Chrome/Edge exist at standard install paths, `live_cdp_verified: False`) |
| `BV2-ENT-06` | Add Linux `weston --backend=headless` / `Xvfb` + `AT-SPI`, Windows VDD + `UIA` `Invoke()`, and macOS secondary-user `AX` backends | Route C Wave 6b-d | planned |
| `BV2-ENT-07` | Add opt-in `Tier 3` sandboxed runtime shape-probe (`CCR-6` Bubblewrap/Podman/AppContainer, `default: off`, `net.none`, 2 s/256 MiB cap) | Route C Phase 5 | partial (default-off argv-only `CCR-6` spec builder for Bubblewrap/Podman/AppContainer in `sandbox_tier3_cache_tier5.py`; live Linux/Win sandbox execution CI pending) |
| `BV2-ENT-08` | Add `Tier 5` lazy content-addressed runtime cache (`uv`/`pnpm`/`mise`/OCI/WASI) with disk cap, uncompressed local NVMe CAS & TBW accounting | Route C Phase 5 | partial (local uncompressed NVMe CAS index, LRU eviction, `FLM-05` `1 GiB` free OS RAM floor & `DRV-13` TBW accounting in `sandbox_tier3_cache_tier5.py`; live package-manager fetch adapters pending) |
| `BV2-ENT-09` | Expand `BV2-IR v2` spec: explicit overflow semantics (`CWE-190`), structs, arrays, strings, bounded loops, `Option`/`Result`, and `foreign` `Opaque` nodes | Core IR | done (`bv2ir_v2.py`) |
| `BV2-ENT-10` | Add live host-compiler verification for `zig`, `wgsl` (`naga`/`tint` active `requires` guard), and `wat` (`wasm-validate` + `wasmtime`) | Track B1→B2 | partial (active WGSL `requires` guard + `zig`/`wat` emitters + optional host probes in `polyglot_tracks_b2_d_f.py`; `zig`/`naga`/`tint`/`wasm-validate`/`wasmtime` missing on this Windows host, `cpp17`/`cpp23` live-verified via `clang++ -Werror`) |
| `BV2-ENT-11` | Extend `profiles/editions-v1.json` with `-Werror`, `c2y`, `c++26`, `rust 2027`, Python `mypy --strict`, TS `tsc --strict`, Go `staticcheck`, C# `-warnaserror` | Edition Drift | done (`repro_gate.py`) |
| `BV2-ENT-12` | Run `polycc_exp.py` + `bench_polycc_exp.py` parity across all 20 sample modules with live `ftlc` binary on Windows & Linux (`>= 2×` win gate) | Route C Phase 2/3 | partial (20-module `BV2-IR v1/v2` cross-check harness in `tools/bv2emit/polycc_parity_runner.py`: 14 v1 + 6 v2 modules 20/20 live-verified via `clang` 23.1.8 & `gcc` 16.2.0 `-std=c2x -Wall -Wextra -Werror`; `ftlc` & `nexus-polycc` absent on this Windows host, `live_ftlc_verified: False`, `>= 2×` gate unmeasured) |
| `BV2-ENT-13` | Add `HistoryTest/` SHA-256 chain `verify` CI workflow check on every PR (`append-only` enforcement) | Enterprise QA | done (`history-test-verify.yml`) |
| `BV2-ENT-14` | Continuous coverage-guided fuzzing (`atheris`/`libFuzzer`/`cargo-fuzz`, `>= 10M` executions on `bv2parse`/`bv2emit`, 0 crashes/hangs) | Enterprise QA | partial (seeded deterministic smoke mutation fuzzer in `sbom_and_fuzz_gate.py`; continuous 10M-exec coverage-guided CI runner pending) |
| `BV2-ENT-15` | Hermetic two-build SHA-256 bit-identity reproducibility gate across Linux & Windows | Release Eng | done (`repro_gate.py`) |
| `BV2-ENT-16` | SLSA Level 3 provenance attestation + SPDX 3.0 / CycloneDX SBOM + license-gate CI workflow | Supply Chain | partial (deterministic CycloneDX 1.5, SPDX 3.0, unsigned SLSA v1.0 provenance & license-isolation gate in `sbom_and_fuzz_gate.py`; ephemeral keyless Sigstore CI signing pending) |
| `BV2-ENT-17` | OS/kernel Track A QEMU + OVMF/Renode boot harness verifying `c_freestanding` and `rust_nostd` emitted artifacts inside `CCR-6` sandbox | Track A / HW | partial (code prototype in `tools/bv2emit/kernel_boot_spec.py`: `c_freestanding` & `rust_nostd` Multiboot2/OVMF boot harness spec + default-off argv-only QEMU builder enforcing `-net none`, `<= 512 MiB`, `<= 15 s`; live QEMU/OVMF/Renode boot pending — `qemu-system-x86_64` missing on this Windows host) |
| `BV2-ENT-18` | Extend `foreign_extract.py` beyond `npm`/`pypi` to `crates.io` (`rustdoc JSON`), Go (`go doc -json`), C/C++ (`libclang`), `.NET` XML, and `.wit` | Route C Phase 5 | partial (static 7-ecosystem extractor in `foreign_extract.py` + `rustdoc` JSON & `go doc` signature extractors in `polyglot_tracks_b2_d_f.py`; live `libclang`/CI probes optional) |
| `BV2-ENT-19` | Add generated-adapter hash stamp (`@generated sha256:<ir-hash>`) and CI drift guard preventing `BV2-IR` ↔ native glue drift (`R4`) | Route C R4 | done (`adapter_stamp.py`) |
| `BV2-ENT-20` | Measure & record `BloodV2` compiler RSS, cold/warm build times, and Wasm size/speed duel in `HistoryTest/` (`HWOPT` `[UNMEASURED]` gap) | Benchmark / HW | done (`bench_footprint.py`) |
