# BloodV2 — Universal Effect-Bounded IR & Polyglot Compiler Master Plan

`BloodV2` is a **public fork of [`anomalyco/blood`](https://github.com/anomalyco/blood) (MIT)** exploring a single compact, effect-bounded authoring language & IR (**`BV2-IR v1`**) that emits idiomatic, **native-compiler-verified** source code across modern, game-dev, shader, HDL, scientific, and legacy programming languages — paired with fast inner-loop check workflows inspired by [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) (tracked read-only as `upstream-ftlc`; **we do NOT use the trademarked "FTLC" name or logo**).

> **Honesty Rule:** Every language backend is tracked strictly by empirical status (`planned` | `ir-mapped` | `prototype` | `verified-roundtrip` | `production`). Unbuilt targets are never claimed functional.

---

## 1. Architecture

```text
BloodV2 Source (.blood / .bv2)
   │   (lexical ownership + needs/fails/provide + requires/ensures)
   ▼
Single-Process Fast Front-End (<250 ms inner check target)
   │
   ▼
BV2-IR v1  (schemas/bv2-ir-v1.schema.json — deterministic typed JSON/CBOR + source spans)
   │
   ├── Tier 1 (prototype verified in tools/bv2emit/!): Rust · C23 · Go · TypeScript · Python
   ├── Tier 2 (planned): Zig · C# · Java · Kotlin · Swift · Wasm · GDScript · UE5 C++ · Luau · HLSL/GLSL/WGSL/MSL
   ├── Tier 3 (planned): Haskell · OCaml · Elixir/Erlang · Scala · Clojure · F# · Julia · R · SQL · Lean 4 / Coq / Rattle
   ├── Tier 4 (planned): Verilog/SystemVerilog · VHDL · Chisel · x86-64/ARM64/RISC-V ASM · freestanding C
   └── Tier 5 (planned): C89/C99 · Fortran · COBOL · Pascal/Delphi · Ada/SPARK · Perl · PHP · Ruby · Bash/PowerShell · Obj-C · Lisp/Scheme/Prolog · BASIC/VB.NET
   │
   ▼
Real Native Host Compiler + Differential Test Gate
   (rustc / clang / gcc / msvc / go / node-ts / python / verilator / ...)
```

## 2. Semantic Fidelity & Safety Contracts

- **Identifier allow-listing (`CWE-94` / `CWE-78`):** Every module, function, parameter, and type identifier is validated strictly before emission.
- **Explicit capabilities (`needs`/`fails`/`provide`):** Functions declaring `needs: ["fs.workspace.ro"]` vs `needs: []` carry those bounds directly into `BV2-IR v1` comments/traits/types across every target language.
- **Pre/post-conditions (`requires`/`ensures`):** Lowered to runtime assertions (`assert` / `debug_assert!` / `if` checks) in target code and ready for formal verifiers (`Rattle` / `Lean` / `Kani` / `CBMC`).
- **Target-specific escapes:** Hardware MMIO, inline assembly, UE5 reflection macros (`UCLASS`/`UPROPERTY`), Verilog clock domains, and COBOL `COMP-3` decimals stay explicit typed `extern_target(...)` islands rather than leaky abstractions.
- **Never trust transpiled output blindly:** Every backend runs the target's real native compiler and compares stdout/exit codes against the reference runner (`tools/bv2emit/test_bv2emit.py`).

## 3. Language Status Matrix

| Status | Languages |
|---|---|
| **`verified-roundtrip` (v0.1 `bv2emit` prototype)** | **Rust (`rustc`)**, **C23 (`clang`/`gcc`)**, **Go (`go`)**, **TypeScript (`node`)**, **Python (`python`)** |
| **`planned` — Tier 1 Systems & App** | Zig, C++23, C#/.NET, Java, Kotlin, Swift, `wasm32-wasip2` |
| **`planned` — Tier 2 Game Dev & Shaders** | GDScript (Godot 4), Unreal Engine 5 C++ wrappers, Unity C#, Lua/Luau, HLSL, GLSL, WGSL, MSL |
| **`planned` — Tier 3 Functional, Data & Proof** | Haskell, OCaml, Elixir, Erlang, Scala, Clojure, F#, Julia, R, SQL, Lean 4, Coq, Rattle |
| **`planned` — Tier 4 HDL & Bare-Metal** | Verilog/SystemVerilog, VHDL, Chisel, x86-64/ARM64/RISC-V ASM, freestanding kernel C |
| **`planned` — Tier 5 Legacy & Historical** | C89/C99, Fortran 77/90/2023, COBOL, Pascal/Delphi, Ada/SPARK, Perl, PHP, Ruby, Bash/PowerShell, Objective-C, Common Lisp/Scheme/Prolog, Classic BASIC/VB.NET |

## 4. Deferred Track: Hermetic Polyglot Sandbox & Virtual Environments

Running 50+ target compilers safely without polluting the host requires a separate backend-neutral sandbox runner (tracked under `Nexus-Mono-Repo` `CCR-6`):
- **WASI Component Model** for pure compute modules.
- **Rootless Bubblewrap (Linux) / Podman / OCI images** for polyglot toolchains.
- **Windows Job Objects / AppContainer** for Windows native checks.
- **Firecracker / QEMU microVMs** for kernel/OS/driver targets.

## 5. Companion Upstreams & Licenses

- `upstream-blood` → [`anomalyco/blood`](https://github.com/anomalyco/blood) (`dev`, **MIT**, Copyright (c) 2026 Anomaly).
- `upstream-ftlc` → [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) (`master`, **MIT + runtime exception**, Copyright (c) 2026 Rysana, Inc.; **FTLC name/logo trademarked** — design reference only, no FTLC source code copied).
- See [BLOODV2-UPSTREAM-SYNC.md](BLOODV2-UPSTREAM-SYNC.md) and `THIRD-PARTY-NOTICES.md`.
