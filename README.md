<div align="center">

<img src="docs/assets/blood.svg" alt="BloodV2" width="260">

# BloodV2

**One effect-bounded workspace & IR (`BV2-IR v1`) for fast, auditable, polyglot development — exporting native code back into any project's original language.**

[Quick Start](#quick-start-zero-config-in-60-seconds) · [Tutorials](#tutorials--working-examples) · [Benchmarks & Evidence](#measured-benchmarks--cross-os-evidence) · [Route C Architecture](#route-c-how-bloodv2-and-nexus-polycc-work-together) · [Honest Status & Credits](#credits-honest-comparison--remaining-gaps)

</div>

> [!IMPORTANT]
> **Fork, License & Trademark Notice:** `nexus-blood` (`Shatoshinakamoto/nexus-blood`, formerly `BloodV2`, **MIT**) is an independent public fork of [`anomalyco/blood`](https://github.com/anomalyco/blood) (MIT, Copyright (c) 2026 Anomaly). It tracks `upstream-blood` (`dev`) and reads [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) / [`Shatoshinakamoto/nexus-polycc`](https://github.com/Shatoshinakamoto/nexus-polycc) as a **separate sibling dev-check compiler** (respecting Rysana, Inc.'s trademark on `"FTLC"`). **Wire schema note:** `bloodv2.*` schema IDs (`bloodv2.ir.v1`, `bloodv2.nexus-workspace.v3`, `bloodv2.shadow-workspace.v1`, `bloodv2.foreign-surface.v1`) remain immutable to preserve SHA-256-chained `HistoryTest/` integrity. **Status:** `0` targets are production-certified yet; today's working toolchain lives in zero-dependency Python stdlib modules under [`tools/bv2emit/`](tools/bv2emit/).

---

## Why `BloodV2` Exists

Developers and coding LLMs lose hours to two recurring friction points:
1. **Ecosystem setup tax:** every language wants a different package manager, lockfile, tsconfig/clangd snippet, linter, and test harness before writing one line of logic.
2. **Ad-hoc debug/test scripts & drift:** LLMs repeatedly author throwaway test scripts, copy-paste glue between languages, and break native error locations.

**`BloodV2` follows the Hybrid Universal Engineering Philosophy** — *simplicity, composability, explicit failure boundaries, zero hidden execution, and empirical measurement ("assume nothing; measure cold and warm separately")* — keeping an **always-free open-source core** that works right alongside existing repos without forcing rewrites of public releases.

---

## What's Shipped & Verified Today

| Capability | Module | Status |
|---|---|---|
| **Auto-detect & zero-exec workspace setup** (`127` primary ecosystems detected live across `482` real repos; emits `nexus-workspace.json`, `dev-check.ps1`, `dev-check.sh`, `.nexus-editorconfig`, `.vscode/tasks.nexus.json`, `.nexus-tsconfig-snippet.json`, `.nexus-clangd.yaml`) | [`tools/bv2emit/workspace_setup.py`](tools/bv2emit/workspace_setup.py) | **Shipped (v3)** — Windows, Linux CI, WSL2 verified |
| **Dedicated non-destructive `.bv2` conversion workspace** (auto-infers `--lang auto`, isolates `.bv2` edits in a sidecar folder, generates `exports/release-diff.patch`, protects hand-edited upstream files via `R4` drift guard) | [`tools/bv2emit/shadow_workspace.py`](tools/bv2emit/shadow_workspace.py) | **Shipped** — live tested on `madler/zlib` (`380.95 ms`) |
| **Built-in LLM debugger, stack-trace mapper & auto-audit** (deterministic frame tracer, native-line → `.bv2` guard mapper, derived boundary/counterexample sweep, `CWE-190` check, live native parity) | [`tools/bv2emit/bv2_debug.py`](tools/bv2emit/bv2_debug.py) | **Shipped** — `bloodv2.auto-audit.v1` JSON output |
| **20-target `BV2-IR v1` polyglot emitter** (`17` live host-compiled & verified on **both Windows & Linux**, `3` syntax-emitted: `zig`, `wgsl`, `wat`) | [`tools/bv2emit/bv2emit.py`](tools/bv2emit/bv2emit.py) | **Shipped (v0.2)** — `20/20` `@generated sha256` stamps |
| **Generated-adapter SHA-256 drift guard (`BV2-ENT-19` / `R4`)** (preserves `#!` shebangs & `#version` GLSL line-1 headers; supports `//`, `#`, `--`, `;`, `;;`, `/*`) | [`tools/bv2emit/adapter_stamp.py`](tools/bv2emit/adapter_stamp.py) | **Shipped** — verified across all 20 targets |
| **Dynamic 7-ecosystem static surface extractor (`BV2-ENT-18`)** (`npm`, `pypi`, `crates`, `go`, `c_abi`, XXE-safe `nuget` XML, `wit` — zero static allow-lists, zero script execution, `OWASP LLM06` poison canary) | [`tools/bv2emit/foreign_extract.py`](tools/bv2emit/foreign_extract.py) | **Shipped (static tier)** — `34` symbols extracted live from `ripgrep/crates/core` |
| **Tamper-evident cross-OS `HistoryTest/` ledger (`BV2-ENT-13`)** (canonical LF writes, `.gitattributes`, SHA-256 hash chain, `unittest`/`node --test`/JSON count parser) | [`scripts/history_test.py`](scripts/history_test.py) | **Shipped** — `14/14` runs intact on Win, Linux CI & WSL2 |
| **GUI harness contract & `polycc-exp` dev-check gate** (`CCR-1` focus-free, `default_enabled: false`, release-slot hard refusal) | [`tools/bv2emit/gui_harness.py`](tools/bv2emit/gui_harness.py), [`polycc_exp.py`](tools/bv2emit/polycc_exp.py) | **Shipped (contracts)** |

> **Honest Note on CLI Integration:** Auto-setup, shadow workspaces, and built-in debugging currently run via zero-dependency Python 3 stdlib commands (`tools/bv2emit/*.py`). Integrating them directly into the compiled `blood init` / `blood debug` Rust/Blood binary is tracked in [`docs/BLOODV2-MASTER-PLAN.md`](docs/BLOODV2-MASTER-PLAN.md). **No untrusted repo install script (`postinstall`, `setup.py`, `build.rs`) is ever auto-executed.**

---

## Quick Start (Zero Config in 60 Seconds)

Prerequisites: **Python 3.10+** (zero `pip` packages needed!). Optional native compilers (`clang`/`gcc`/`rustc`/`go`/`node`/`javac`/`dotnet`/`sqlite3`/`glslangValidator`/`llvm-as`/`as`/`pwsh`/`bash`/`gawk`) unlock live parity verification for each target.

```sh
git clone https://github.com/Shatoshinakamoto/nexus-blood.git
cd BloodV2

# 1. Auto-detect ANY existing project & generate safe zero-exec starter configs
python tools/bv2emit/workspace_setup.py /path/to/any-repo --emit-configs /tmp/starter-bundle

# 2. One-command dedicated conversion workspace (--lang auto infers dominant target!)
python tools/bv2emit/shadow_workspace.py init /path/to/any-repo /path/to/my-bv2-space

# 3. Audit every .bv2 module, emit @generated sha256 code & inspect release-diff.patch
python tools/bv2emit/shadow_workspace.py export /path/to/my-bv2-space

# 4. Only when ready for a public release (refuses overwrite if upstream file was hand-edited!):
python tools/bv2emit/shadow_workspace.py export /path/to/my-bv2-space --apply-to-source
```

Verify the full test suite and tamper-evident run ledger:

```sh
python scripts/history_test.py verify
python -m unittest discover -s tools/bv2emit -p "test_*.py"
```

---

## Tutorials & Working Examples

### Tutorial 1: Write Once in `.bv2`, Emit Verified Code to 20 Targets

Create `budget.bv2`:

```text
module corpus_guard;
#[profile(hosted)]
fn remaining_budget(cap: i64, used: i64) -> i64 needs [] fails [] requires(used >= 0) requires(cap >= used) { cap - used }
entry remaining_budget(100, 58);
```

Emit to C23, Rust, Go, TypeScript, Python, SQL, GLSL, LLVM IR, or x86-64 ASM:

```sh
python tools/bv2emit/bv2emit.py budget.bv2 --lang c --out out/budget.c
python tools/bv2emit/bv2emit.py budget.bv2 --lang rust --out out/budget.rs
python tools/bv2emit/bv2emit.py budget.bv2 --lang python --out out/budget.py
```

Emitted C output (stamped with `@generated sha256:<ir-hash>` by `adapter_stamp.py`):

```c
// @generated sha256:11afa3ebe27633e130dfe4582287291b02a5b07cf756e79050119aeec3fe37bd — DO NOT EDIT BY HAND (BV2-ENT-19)
// Generated by BloodV2 bv2emit v0.2 from module 'corpus_guard' (schema bloodv2.ir.v1)
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
static int64_t remaining_budget(int64_t cap, int64_t used) {
    if (!(used >= 0)) { fprintf(stderr, "requires violated\n"); exit(1); }
    if (!(cap >= used)) { fprintf(stderr, "requires violated\n"); exit(1); }
    return (cap - used);
}
int main(void) { printf("%lld\n", (long long)remaining_budget(INT64_C(100), INT64_C(58))); return 0; }
```

### Tutorial 2: Built-In LLM Debugging & Zero-Script Auto-Audit

Instead of asking an LLM to write throwaway pytest/jest/C harness scripts:

```sh
# Deterministic frame trace with exact failing predicate & fix hint:
python tools/bv2emit/bv2_debug.py trace budget.bv2 --args 10,25

# Full auto-audit: boundary sweep + negative counterexamples + CWE-190 check + live parity:
python tools/bv2emit/bv2_debug.py audit budget.bv2 --langs python,ts,c
```

Actual JSON frame returned by `trace --args 10,25`:

```json
{
  "schema": "bloodv2.stack-trace.v1",
  "status": "requires_violated",
  "module": "nexus_guard",
  "frames": [{
    "frame": 0,
    "function": "remaining_budget",
    "bv2_guard_index": 1,
    "locals": { "cap": 10, "used": 25 },
    "failed_predicate": "cap >= used",
    "evaluated": "10 >= 25 -> false"
  }],
  "hint": "Adjust inputs so `cap >= used` holds (current: 10 >= 25)."
}
```

### Tutorial 3: Keep a Sidecar Conversion Space Alongside an Existing Repo

```sh
# Automatically picks target language (`c` for zlib, `python` for flask, `rust` for ripgrep)
python tools/bv2emit/shadow_workspace.py init /path/to/zlib /path/to/zlib-bv2

# Check whether upstream moved or any exported file was hand-edited
python tools/bv2emit/shadow_workspace.py status /path/to/zlib-bv2

# Stage exports/release-diff.patch and run auto-audit (source repo stays untouched!)
python tools/bv2emit/shadow_workspace.py export /path/to/zlib-bv2
```

Live result against real `madler/zlib`: **`380.95 ms`**, `6` zero-exec starter configs generated, `6` audit cases + live `clang` compile/run/negative-trap parity passed, `0` mutations to `zlib`.

---

## Measured Benchmarks & Cross-OS Evidence

Every number below comes directly from append-only, SHA-256-chained runs in [`HistoryTest/`](HistoryTest/INDEX.csv), GitHub Actions `ubuntu-latest`, or local `WSL Ubuntu-22.04` (`Linux 6.18.58.1`). **Nothing is estimated or extrapolated.**

### Real Optimization Win: `workspace_setup.py` on `ollama/ollama` (`135.6×` Faster, `0%` False Negatives)
| Version | Method | `ollama/ollama` Scan Time | CGo Bridge Detected? |
|---|---|---:|---|
| BEFORE (`wave1`) | Read `4 KiB` of every `.go`/`.rs` file | `11,298 ms` | Yes |
| Mid (`wave1-opt`) | Early-stop + `MAX_CONTENT_PROBES = 64` | `87.7 ms` (`128.8×`) | **No (caught false negative!)** |
| **AFTER (`wave1-v3`)** | Early-stop + zero-open `go`+`c_cpp` heuristic | **`83.32 ms` (`135.6×`)** | **Yes (`go_cgo_possible_native_bridge`)** |

### Full-Scale Polyglot Corpus Validation (Wave 2: `482` Real Cloned Public Repos)
- **`482` real repos** (`12/12` `Shatoshinakamoto` non-NEXUS public repos + `470` popular public repos; `10.46 GB` in git-ignored `contextGitIgnored/corpus-tests/`, zero external source committed) — full ledger: [`docs/CORPUS-WAVE2-SUMMARY.md`](docs/CORPUS-WAVE2-SUMMARY.md) & [`docs/CORPUS-WAVE2-CITATIONS.md`](docs/CORPUS-WAVE2-CITATIONS.md).
- **`127` distinct primary ecosystems** detected live; **`68/87` core groups `>= 5` repos** + **`16` Section-7 specialized/industrial languages** (exact `19/87` deficits listed honestly in summary).
- **`83` opaque incremental-cache triggers caught (`Route C R3`):** `25` `go_cgo_possible_native_bridge`, `25` `gradle_imperative_config`, `19` `rust_build_rs_implicit_inputs`, `7` `zig_comptime_build_script`, `4` `rust_proc_macro_opaque`, `1` `go_cgo_opaque_c_dep`, `1` `kernel_kbuild_freestanding`, `1` `hdl_global_macro_header`.
- **`bv2emit.py` 20-target matrix:** **`17/20` live host pass** on **both Windows & Linux `ubuntu-latest`** (`3` syntax-emitted: `zig`/`wgsl`/`wat`, **`0` failed**, **`20/20` `@generated sha256` stamps**).
- **Cross-OS bugs caught & fixed live (Windows NTFS vs. Linux ext4):**
  - `HistoryTest/` CRLF→LF SHA-256 mismatch across all repos → fixed with canonical LF writes + `.gitattributes`.
  - `pub-pure-bash` passed MSYS2 `sh` (`bash`) on Windows, failed Debian `/bin/sh` (`dash`) on Linux → fixed to run `bash -n` on bash scripts (`12/12` Linux showcase pass!).
  - `lpil/wisp` (`?`) and `TG9541/stm8ef` (`>`) fail Windows NTFS checkout; **both verified clean checkout & scan on Linux ext4**.
  - **WSL2 `9p` bridge tax measured:** scanning all `482` repos takes **`26.08 s`** on native Windows NTFS vs. **`198.90 s`** over WSL2 `/mnt/a` (`7.63×` slower) with **100% bit-for-bit parity** (`127` ecosystems, `83` triggers, `171` JS/TS → `ftl-ts` hint on Linux).

### `bv2emit.py` Cold / Warm Timing Snapshot (`Win11` vs. `ubuntu-latest`)
| Target | Emit ms | Windows Cold / Warm ms | Linux Cold / Warm ms | Neg Trap (Win / Linux) |
|---|---:|---|---|---|
| `c` (`clang -Werror`) | `0.13` | `145.7 / 127.9` | `44.5 / 43.1` | `1` / `1` |
| `cpp` (`clang++ -Werror`) | `0.14` | `543.5 / 505.7` | `256.4 / 249.1` | `3` / `-6` (`SIGABRT`) |
| `rust` (`rustc -D warnings`) | `0.09` | `528.2 / 236.4` | `52.4 / 52.3` | `101` / `101` |
| `go` (`go run`) | `0.13` | `3283.6 / 218.9` | `94.7 / 34.7` | `1` / `1` |
| `ts` (`node`) | `0.14` | `67.7 / 63.0` | `49.6 / 49.4` | `1` / `1` |
| `python` | `0.14` | `35.4 / 23.4` | `9.2 / 7.7` | `1` / `1` |
| `csharp` (`dotnet`) | `0.17` | `3421.2 / 1889.3` (`net10.0`) | `1947.4 / 1285.8` (`net11.0`) | `3762504530` / `134` |
| `sql` (`sqlite3`) | `0.05` | `16.5 / 7.4` | `1.8 / 1.3` | — |
| `glsl` (`glslang+spirv-val`) | `0.06` | `99.2 / 87.9` | `61.2 / 58.6` | — |
| `llvm_ir` (`llvm-as`) | `0.15` | `29.4 / 18.7` | `10.9 / 9.2` | — |
| `x86_64_asm` (`GNU as`) | `0.14` | `22.5 / 14.6` | `1.5 / 1.4` | — |

---

## Route C: How `BloodV2` and `nexus-polycc` Work Together

Both forks share the **same `482`-repo Wave 2 corpus** with clean separation of responsibilities:

| Layer | Repository | Role |
|---|---|---|
| **Polyglot authoring, workspace setup, shadow export, LLM debug & audit** | **`BloodV2`** (this repo) | `.bv2` → `BV2-IR v1` → 20 targets, `workspace_setup` v3, `shadow_workspace`, `bv2_debug`, `foreign_extract` (7 ecosystems), `adapter_stamp` |
| **Fast C/C++/GPU dev-check, `compile_commands.json` & SARIF 2.1.0 gate** | [`nexus-polycc`](https://github.com/Shatoshinakamoto/nexus-polycc) | 34 compiler/ABI profiles (`25/25` experimental explicitly `dev_check_only: true`), `sarif_gate`, `PE/COFF` & `ELF64` ABI smokes, 20-repo C/C++/CUDA/GPU replay (`17/20` Win, `18/20` Linux incl. `llm.c`!) |
| **Production release builds** | `Clang` / `GCC` / `MSVC` / `rustc` / `go` / `tsc` | **Hard rule:** experimental fast-check backends are blocked from release artifact slots |

---

## Credits, Honest Comparison & Remaining Gaps

- **Upstream `anomalyco/blood`** ([MIT](LICENSE), Copyright (c) 2026 Anomaly) — original Blood compiler, effect system, `bsqlite`, `ui`, property testing, and `verify` model checker (`~0.2 s` incremental check and `25%–27%` smaller gzipped Wasm vs Rust reported upstream). **Verified upstream gaps motivating `BloodV2`:** early pre-alpha with documented ownership-checker gaps, unaudited pure-Blood crypto/TLS (`crypto.awslc` recommended), experimental Windows support, `ui` lists macOS/Linux only, `blood lint --fix` review issue `#4980`, and single-language focus without automatic polyglot export workspaces.
- **Upstream `rysana-os/ftlc`** (MIT + runtime exception, Copyright (c) 2026 Rysana, Inc.) — design reference for fast-check C23/C++23 architecture (`"FTLC"` trademark respected; sibling fork named `nexus-polycc`).
- **Full Audit & Docs:**
  - [`docs/HISTORYTEST-AUDIT-AND-HARDENING.md`](docs/HISTORYTEST-AUDIT-AND-HARDENING.md) — every failure across all `22` runs + permanent fixes
  - [`docs/CORPUS-WAVE2-SUMMARY.md`](docs/CORPUS-WAVE2-SUMMARY.md) & [`docs/CORPUS-WAVE2-CITATIONS.md`](docs/CORPUS-WAVE2-CITATIONS.md) — all `482` repo citations, SHAs & license hashes
  - [`docs/BLOODV2-MASTER-PLAN.md`](docs/BLOODV2-MASTER-PLAN.md) — `BV2-ENT-01..20` enterprise roadmap & Section-7 specialized languages
  - [`docs/bv2-llms.txt`](docs/bv2-llms.txt) — offline compact sheet for coding LLMs
- **Executing LLM Agent Credit:** Test runs, harness engineering, cross-OS bug fixes, and documentation prepared with **Antigravity (Google DeepMind) — Gemini session**.
- **What we do NOT claim yet:** `0` targets are production-certified; `BV2-IR v1` covers pure bounded numeric/guard logic (`BV2-IR v2` for structs/loops/strings/full-repo transpilation is tracked in `BV2-ENT-09`); `zig`/`wgsl`/`wat` lack host compiler execution on these runners (`BV2-ENT-10`); and `blood init` / `blood debug` compiled binary integration awaits future Rust/Blood compiler milestones.

---

<details>
<summary><strong>Upstream <code>anomalyco/blood</code> Documentation & Packages Reference</strong></summary>

Original Blood compiler directories remain intact in this fork:
- [`examples/`](examples/README.md) · [`apps/`](apps/) (`bgrep`, `bfd`, `bjq`) · [`std/`](std/) · [`pkg/`](pkg/) (`ui`, `tui`, `sql`, `bsqlite`, `http`, `grpc`, `crypto.awslc`, `tls.awslc`, `verify`, compression, data formats) · [`editors/`](editors/README.md) · [`docs/guide/`](docs/guide/README.md) · [`docs/windows-bootstrap.md`](docs/windows-bootstrap.md) · [`.github/SECURITY.md`](.github/SECURITY.md).
- For real apps using upstream Blood packages, always prefer `crypto.awslc` / `tls.awslc` (audited AWS-LC) over `crypto.Unaudited` / `tls.Unaudited`.

</details>

## License

MIT — see [`LICENSE`](LICENSE). External corpus repositories are cloned strictly into git-ignored local temp folders for read-only verification and are never redistributed in this repository.
