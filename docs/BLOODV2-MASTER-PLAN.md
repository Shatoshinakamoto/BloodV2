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
| **B2 — Modern Systems & App** | `planned` | **C++** (other editions `11`/`14`/`17`/`23`/`26`; C++20 verified in Track B1), **Zig** (syntax emitter in `bv2emit.py`; compiler check pending), **Kotlin**, **Swift** (`5`/`6`), **Dart**, **Objective-C / Objective-C++**, **Groovy**, **Scala**, **Mojo**, **Odin**, **Hare**, **V**, **Nim**, **Crystal**, **D**, **Austral**, **Vale**, **Carbon**, **Hylo**, **Roc**, **Blood** (upstream), **WebAssembly (`wasm32-wasip2` / GC / Component Model)** |
| **C — Game Dev, Spatial & GPU Compute** | `planned` | **GDScript (Godot 4)**, **Unreal Engine 5 C++ (`UCLASS`/`UPROPERTY` wrappers)**, **Blueprint IR (`U39`)**, **Verse (UEFN)**, **Unity C#**, **Lua / Luau (Roblox)**, **AngelScript**, **Squirrel**, **Wren**, **HLSL**, **GLSL**, **WGSL**, **MSL (Metal)**, **SPIR-V**, **CUDA C++**, **HIP / ROCm**, **SYCL**, **OpenCL**, **PTX / SASS**, **TileLang**, **Triton** |
| **D — Functional, Logic, Data, Scientific & Proofs** | `planned` | **Haskell**, **OCaml**, **Gleam**, **Elixir**, **Erlang**, **Clojure / ClojureScript**, **F#**, **PureScript**, **Elm**, **Idris 2**, **Agda**, **Lean 4**, **Coq / Rocq**, **Isabelle**, **F\***, **Dafny**, **Rattle**, **Julia**, **R**, **MATLAB / Octave**, **Wolfram**, **SAS**, **Stata**, **SQL** (`ANSI`, `Postgres`, `SQLite`, `DuckDB`, `MySQL`, `T-SQL`, `PL/SQL`), **GraphQL**, **Solidity**, **Vyper**, **Move**, **Cairo** |
| **E — Hardware (HDL), Low-Level & IRs** | `planned` | **SystemVerilog / Verilog**, **VHDL**, **Chisel**, **Bluespec**, **Amaranth**, **x86-64 / ARM64 / RISC-V / MIPS / PowerPC / WASM Text (`.wat`)**, **BPF / eBPF**, **LLVM IR**, **MLIR**, **QBE**, **Cranelift IR**, **CIRCT** |
| **F — Legacy, Historical, Shell, Config & Docs** | `planned` | **Fortran** (`66`/`77`/`90`/`2003`/`2023`), **COBOL** (`85`/`2002`/`2023`, `COMP-3` decimals), **Pascal / Object Pascal / Delphi**, **Ada / SPARK**, **Modula-2 / Oberon / Eiffel**, **ALGOL / Simula / Smalltalk**, **APL / J / K / BQN**, **Forth / Factor**, **Prolog / Mercury / Datalog**, **Perl**, **PHP / Hack**, **Ruby**, **Tcl**, **Awk / sed**, **Bash / POSIX `sh` / Zsh / Fish / PowerShell / Batch**, **ActionScript / CoffeeScript / ABAP / Apex / RPG / Classic BASIC / VB6 / VB.NET**, **Common Lisp / Scheme / Racket / Emacs Lisp**, **PostScript / TeX / XSLT**, **Nix / HCL (Terraform) / Starlark / Jsonnet / Rego / Protobuf / Cap'n Proto / FlatBuffers / HTML / CSS / SVG / XML / JSON / YAML / TOML** |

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
