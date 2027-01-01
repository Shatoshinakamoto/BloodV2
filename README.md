<div align="center">

<img src="docs/assets/blood.svg" alt="nexus-blood" width="260">

# nexus-blood

**One effect-bounded workspace, IR (`BV2-IR v1`), and built-in LLM debug/lint/test API for fast, auditable, polyglot development — exporting native code back into any project's original language.**

[Quick Start](#quick-start-zero-config-in-60-seconds) · [Tutorials & `arena.ai` Sandbox](#tutorials--working-examples) · [Built-In LLM API](#built-in-adaptive-llm-api-replacing-ad-hoc-test-scripts) · [Measured Benchmarks](#measured-benchmarks--cross-os-evidence) · [Route C Architecture](#route-c-how-nexus-blood-and-nexus-polycc-work-together) · [Credits & Honest Gaps](#credits-honest-comparison--remaining-gaps)

</div>

> [!IMPORTANT]
> **Fork, Rename, License & Trademark Notice:** **`nexus-blood`** (`Shatoshinakamoto/nexus-blood`, renamed live from `BloodV2` on `2027-01-01`, **MIT**) is an independent public fork of [`anomalyco/blood`](https://github.com/anomalyco/blood) (MIT, Copyright (c) 2026 Anomaly), forked from upstream `dev` commit [`3f2e6966c17e10f5c7b2ccffbc99880959883ffc`](https://github.com/anomalyco/blood/commit/3f2e6966c17e10f5c7b2ccffbc99880959883ffc) (`3f2e6966c17`, `2026-12-31T12:36:33Z`, `"test(mcp): deduplicate tasks and subscriptions tests (#13768)"`; post-`v0.0.19` release seed [`2d107f137191`](https://github.com/anomalyco/blood/commit/2d107f137191b2c89b36998034017627a48fbf34); first fork commit [`96f82269a717`](https://github.com/Shatoshinakamoto/nexus-blood/commit/96f82269a717431894487a63c28b14c72a6c06f1)). It tracks `upstream-blood` (`dev`) and reads [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) / [`Shatoshinakamoto/nexus-polycc`](https://github.com/Shatoshinakamoto/nexus-polycc) as a **separate sibling dev-check compiler** (respecting Rysana, Inc.'s trademark on `"FTLC"`). **Wire schema compatibility:** `bloodv2.*` schema IDs (`bloodv2.ir.v1`, `bloodv2.nexus-workspace.v3`, `bloodv2.shadow-workspace.v1`, `bloodv2.foreign-surface.v1`) remain immutable to preserve SHA-256-chained `HistoryTest/` integrity. **Status:** `0` targets are production-certified yet; today's working polyglot toolchain lives in zero-dependency Python 3 stdlib modules under [`tools/bv2emit/`](tools/bv2emit/).

---

## Why `nexus-blood` Exists

Developers and coding LLMs lose huge amounts of time and context tokens to three recurring problems:
1. **Ecosystem setup tax:** every language wants a different package manager, lockfile, tsconfig/clangd snippet, linter, and test harness before writing one line of code.
2. **Ad-hoc debug/test/UI-diff script churn:** LLMs spend extra turns writing throwaway test scripts, scraping raw multi-hundred-line error logs, and losing track of original error locations.
3. **Restricted sandbox blind spots:** hosted Python-only sandboxes (like `arena.ai`-style code interpreters) lack `rustc`, `clang`, `go`, `dotnet`, `javac`, or GPU toolchains — leaving models unable to verify contracts, catch overflow/UB divergence, or hand back clean, release-ready target code.

**`nexus-blood` follows the Hybrid Universal Engineering Philosophy** — *simplicity, composability, explicit failure boundaries, zero hidden script execution, token-cheap diagnostics (`C_loop`), and empirical measurement ("assume nothing; measure cold and warm separately")* — keeping an **always-free open-source core** that works alongside existing repositories without disrupting public releases.

---

## What's Shipped & Verified Today

| Capability | Module | Status |
|---|---|---|
| **Wave 4 `768`-repo real `.bv2` `v1 -> v2` edit → transpile → apply validation (`BV2-ENT-21..23`)** (**`768/768` = `100.0%`**, `0` failed, `0` skipped, **`60` languages / `60` industry categories**, **`20/20` live host compilers/runtimes** verified `v1=42 -> v2=137`, `345` host-executed/compiled repos + `423` AST/contract/stamp/diff/`R4` drift verified, JSON-safe `@generated` stamp for `blueprint_ir_u39`) | [`run_corpus_wave4_roundtrip.py`](tools/bv2emit/run_corpus_wave4_roundtrip.py) · [`industry_extra_emitters.py`](tools/bv2emit/industry_extra_emitters.py) · [`CORPUS-WAVE4-ROUNDTRIP-100PCT-SUMMARY.md`](docs/CORPUS-WAVE4-ROUNDTRIP-100PCT-SUMMARY.md) | **Shipped — `768/768` (`100.0%`)** |
| **Auto-detect & zero-exec workspace setup** (`127` primary ecosystems detected live across **`656` real repos** in **`3.68 s`**; BFS traversal + `HistoryTest` skip + `LICENSE-*` detection; emits `nexus-workspace.json`, `dev-check.ps1`, `dev-check.sh`, `.nexus-editorconfig`, `.vscode/tasks.nexus.json`, `.nexus-tsconfig-snippet.json`, `.nexus-clangd.yaml`) | [`tools/bv2emit/workspace_setup.py`](tools/bv2emit/workspace_setup.py) | **Shipped (v3)** — `os.scandir()` + BFS + O(1) maps (**`7.01×` faster**) |
| **Dedicated non-destructive `.bv2` conversion workspace** (auto-infers `--lang auto`, isolates `.bv2` edits in a sidecar folder, generates `exports/release-diff.patch`, guards hand-edited upstream files via `R4` drift check) | [`tools/bv2emit/shadow_workspace.py`](tools/bv2emit/shadow_workspace.py) | **Shipped** — zero-subproc `.git/HEAD` (**`178.5×` faster**), live tested on `madler/zlib` (`380.95 ms`) |
| **Built-in adaptive LLM workflow API** (`inspect`, SARIF 2.1.0 `lint`, adaptive `check`, **`--sandbox-only` `arena.ai` mode** + `verification-handoff.json`, `gui_debug_session` semantic a11y diff, `--compact` token savings report) | [`tools/bv2emit/bv2_llm_api.py`](tools/bv2emit/bv2_llm_api.py) | **Shipped** — zero `pip` deps, honest `"sandbox_verified_only"` labeling |
| **Built-in LLM debugger, stack-trace mapper & auto-audit (v2)** (frame tracer, native-line → `.bv2` guard mapper, **`i32`/`i53`/`i64` cross-target overflow/UB detection**, live native parity across **6 hosted targets**: `python`, `ts`, `c`, `cpp`, `rust`, `go`) | [`tools/bv2emit/bv2_debug.py`](tools/bv2emit/bv2_debug.py) | **Shipped (v2)** — `bloodv2.auto-audit.v1` JSON output |
| **20-target `BV2-IR v1` polyglot emitter** (`17` live host-compiled & verified on **both Windows & Linux**, `3` syntax-emitted: `zig`, `wgsl`, `wat`) | [`tools/bv2emit/bv2emit.py`](tools/bv2emit/bv2emit.py) | **Shipped (v0.2)** — `20/20` `@generated sha256` stamps |
| **Generated-adapter SHA-256 drift guard (`BV2-ENT-19` / `R4`)** (preserves `#!` shebangs & `#version` GLSL headers; supports `//`, `#`, `--`, `;`, `;;`, `/*`) | [`tools/bv2emit/adapter_stamp.py`](tools/bv2emit/adapter_stamp.py) | **Shipped** — verified across all 20 targets |
| **Dynamic 7-ecosystem static surface extractor (`BV2-ENT-18`)** (`npm`, `pypi`, `crates`, `go`, `c_abi`, XXE-safe `nuget` XML, `wit` — zero static allow-lists, zero script exec, `OWASP LLM06` poison canary) | [`tools/bv2emit/foreign_extract.py`](tools/bv2emit/foreign_extract.py) | **Shipped (static tier)** — `34` symbols extracted live from `ripgrep/crates/core` |
| **Focus-free GUI harness contract & `polycc-exp` gate** (`CCR-1` focus preservation, `CCR-5` zero residual RAM, `CCR-6` egress deny, release-slot hard refusal) | [`gui_harness.py`](tools/bv2emit/gui_harness.py), [`polycc_exp.py`](tools/bv2emit/polycc_exp.py) | **Shipped (contracts)** — live CDP adapter pending |
| **Tamper-evident cross-OS `HistoryTest/` ledger (`BV2-ENT-13`)** (canonical LF writes, `.gitattributes`, SHA-256 chain, `unittest`/`node --test`/JSON parser) | [`scripts/history_test.py`](scripts/history_test.py) | **Shipped** — verified on Win, Linux CI & WSL2 |

> **Honest Note on CLI Integration:** Auto-setup, shadow workspaces, debugging, and the LLM API currently run as zero-dependency Python 3 stdlib commands (`tools/bv2emit/*.py`). Compiling them directly into the native `blood init` / `blood debug` Rust/Blood binary is tracked in [`docs/BLOODV2-MASTER-PLAN.md`](docs/BLOODV2-MASTER-PLAN.md). **No untrusted repo install script (`postinstall`, `setup.py`, `build.rs`) is ever auto-executed.**

---

## Quick Start (Zero Config in 60 Seconds)

Prerequisites: **Python 3.10+** (zero `pip` packages!). Optional native compilers (`clang`/`gcc`/`rustc`/`go`/`node`/`javac`/`dotnet`/`sqlite3`/`glslangValidator`/`llvm-as`/`as`/`pwsh`/`bash`/`gawk`) unlock live native parity verification.

```sh
git clone https://github.com/Shatoshinakamoto/nexus-blood.git
cd nexus-blood

# 1. Auto-detect ANY existing project & emit safe zero-exec starter configs
python tools/bv2emit/workspace_setup.py /path/to/any-repo --emit-configs /tmp/starter-bundle

# 2. One-command dedicated conversion workspace (--lang auto infers dominant target!)
python tools/bv2emit/shadow_workspace.py init /path/to/any-repo /path/to/my-bv2-space

# 3. Audit .bv2 modules, emit @generated sha256 code & inspect release-diff.patch
python tools/bv2emit/shadow_workspace.py export /path/to/my-bv2-space

# 4. Apply back to the original repo only when ready (refuses overwrite on hand-edits!)
python tools/bv2emit/shadow_workspace.py export /path/to/my-bv2-space --apply-to-source
```

Verify the full test suite and tamper-evident run ledger:

```sh
python scripts/history_test.py verify
python -m unittest discover -s tools/bv2emit -p "test_*.py" -t tools/bv2emit
```

---

## Built-In Adaptive LLM API (Replacing Ad-Hoc Test Scripts)

Instead of spending 3–6 turns authoring throwaway shell, pytest, jest, or C harnesses, LLMs (and IDEs/MCP servers) call **`tools/bv2emit/bv2_llm_api.py`** directly with `--compact` for minimal context-token burn (`C_loop`):

```sh
# 1. Zero-exec project discovery (ecosystems, opaque R3 triggers, Tier-0 commands)
python tools/bv2emit/bv2_llm_api.py --compact inspect /path/to/any-repo

# 2. Adaptive linter -> validated SARIF 2.1.0 (catches missing requires & i32/i53/i64 overflow/UB)
python tools/bv2emit/bv2_llm_api.py --compact lint budget.bv2

# 3. Full adaptive boundary sweep + live parity across 6 compiled/runtime targets
python tools/bv2emit/bv2_llm_api.py --compact check budget.bv2 --langs python,ts,c,cpp,rust,go

# 4. Deterministic step tracer & failing-predicate counterexample frame
python tools/bv2emit/bv2_debug.py trace budget.bv2 --args 10,25
```

Custom project scripts remain 100% supported — `bv2_llm_api.py` removes the repetitive boilerplate so LLMs spend turns on actual source changes instead of scaffolding test scripts.

---

## Tutorials & Working Examples

### Tutorial 1: Write Once in `.bv2`, Emit Stamped Code to 20 Targets

Create `budget.bv2`:

```text
module corpus_guard;
#[profile(hosted)]
fn remaining_budget(cap: i64, used: i64) -> i64 needs [] fails [] requires(used >= 0) requires(cap >= used) { cap - used }
entry remaining_budget(100, 58);
```

Emit verified native adapters (`@generated sha256:<ir-hash>`):

```sh
python tools/bv2emit/bv2emit.py budget.bv2 --lang c --out out/budget.c
python tools/bv2emit/bv2emit.py budget.bv2 --lang rust --out out/budget.rs
python tools/bv2emit/bv2emit.py budget.bv2 --lang python --out out/budget.py
```

### Tutorial 2: `arena.ai`-Style Python-Only Sandbox Workflow (Zero Target Compilers Installed)

If an LLM runs inside a restricted Python-only sandbox (no `rustc`, `clang`, `go`, `node`, `javac`, or `dotnet` installed), it can still verify logic, preconditions, `i32`/`i53`/`i64` overflow safety, and SARIF lints — then hand back stamped target files plus a **mandatory Dual-Compiler verification manifest**:

```sh
python tools/bv2emit/bv2_llm_api.py --compact check budget.bv2 \
  --sandbox-only --langs rust,c,ts,sql --emit-dir out/
```

Outputs created in `out/`:
- `corpus_guard.rs`, `corpus_guard.c`, `corpus_guard.ts`, `corpus_guard.sql` — stamped with `@generated sha256:<ir-hash>`.
- **`verification-handoff.json`** — explicitly labeled `"status": "sandbox_verified_only"` with exact host/CI commands (`rustc --edition=2024 -D warnings`, `clang -std=c2x -Wall -Wextra -Werror`, `npx tsc --noEmit && node`, `sqlite3 :memory:`).
- **`not_verified_in_sandbox`** — loudly lists what a Python-only sandbox **cannot** prove (target borrow/type/lifetime rules, ABI struct layout, concurrency/GC drop timing, native build scripts/linkers). **We never pretend sandbox-only checks equal production compilation.**

### Tutorial 3: Built-In Focus-Free GUI Debugging (`gui_debug_session`)

`bv2_llm_api.gui_debug_session()` wraps `gui_harness.run_gui_trace()` to enforce **`CCR-1`** (fails immediately if foreground window ID changes), **`CCR-5`** (`idle_residual_mb == 0` after teardown), and **`CCR-6`** (`egress_policy == "deny"`), and returns a compact semantic **accessibility-tree diff** (`added`, `removed`, `changed` nodes) instead of forcing LLMs to parse giant screenshots on every click:

```python
import sys
sys.path.insert(0, "tools/bv2emit")
import bv2_llm_api

# Pass any Driver implementing GuiDriver (virtual mock for unit tests, or cdp_headless in live runs).
# Output carries "live_compositor_verified": false for virtual drivers so tests stay honest.
```

### Tutorial 4: Keep a Sidecar Conversion Space Alongside an Existing Repo

```sh
python tools/bv2emit/shadow_workspace.py init /path/to/zlib /path/to/zlib-bv2
python tools/bv2emit/shadow_workspace.py status /path/to/zlib-bv2
python tools/bv2emit/shadow_workspace.py export /path/to/zlib-bv2
```

Live result against real `madler/zlib`: **`380.95 ms`**, `6` zero-exec starter configs generated, `6` audit cases + live `clang` compile/run/negative-trap parity passed, `0` mutations to `zlib`.

---

## Measured Benchmarks & Cross-OS Evidence

Every number below comes from append-only, SHA-256-chained runs in [`HistoryTest/`](HistoryTest/INDEX.csv), GitHub Actions `ubuntu-latest`, or local `WSL Ubuntu-22.04` (`Linux 6.18.58.1`). **Nothing is estimated or extrapolated.**

### Measured Uncontested BEFORE → AFTER Optimizations (`2027-01-01`)

| Target | Optimization | BEFORE | AFTER | Speedup | Verification |
|---|---|---:|---:|---:|---|
| `workspace_setup.py` on `ollama/ollama` | Early-stop + zero-open `go`+`c_cpp` heuristic | `11,298 ms` | **`83.32 ms`** | **`135.6×`** | CGo bridge still detected (`0%` false neg) |
| `workspace_setup.py` across **`656` repos** (8t) | Iterative `os.scandir()` + precomputed O(1) marker maps | `25,784.7 ms` | **`3,675.7 ms`** | **`7.01×`** | **`0` parity diffs** (`127` primary, `130` triggers) |
| `run_corpus_wave2.py` e2e | Zero-subproc `.git/{config,HEAD,packed-refs}` + `os.scandir()` license + parallel 6w 20-target + Win `system32\bash.exe` stub fix | `46.321 s` (`482` repos) | **`13.325 s`** (`656` repos, `scan_wall_ms: 4,392.6`) | **`3.48×`** (`+36%` repos) | **`12/12` showcase**, `17/20` live + `3` syntax-only, `0` fail |
| `shadow_workspace._git_head()` (50 repos) | Direct `.git/HEAD` + `packed-refs` read (zero `git.exe` spawns) | `1,925.26 ms` | **`10.78 ms`** | **`178.5×`** | `parity=True` across 50 real clones |
| `nexus-polycc` Wave 3 (`65` compiler checks) | Parallel 8w header checks + `:` fast-skip in `normalize_sarif()` | `15.654 s` | **`4.770 s`** | **`3.28×`** | `22/22` C parity, `18/21` C++17 pass, `3/3` CI green |
| `nexus-router` `sliceDiagnosticsTopK` | Bounded `seenRaw` `Set` + single-pass `WS_RUN_RE` + `slice(0,240)`-first | `354.4 ms` | **`29.89 ms`** (`spam_noisy`) | **`11.86×`** | Exact parity; `unique_clean`: `1.61×`, `1,937 rps`, `3/3` CI green |
| `nexus-router` `deduplicateNexusCatalog` (`10k` rows) | Skip redundant regexes + in-place `pushRangeMut` | `219.75 ms` | **`142.47 ms`** | **`1.54×`** | Exact parity across edge cases |

### Wave 3 Polyglot Corpus Coverage (`656` Real Cloned Public Repos)
- **`656` real repos** (`12/12` `Shatoshinakamoto` non-NEXUS public repos + `644` popular public repos; git-ignored `contextGitIgnored/corpus-tests/`, zero external source committed) — full ledger: [`docs/CORPUS-WAVE2-SUMMARY.md`](docs/CORPUS-WAVE2-SUMMARY.md) & [`docs/CORPUS-WAVE2-CITATIONS.md`](docs/CORPUS-WAVE2-CITATIONS.md).
- **`127` distinct primary ecosystems**, **`69/88` core groups `>= 5` repos**, **`16` Section-7 specialized languages**, **`130` opaque incremental-cache triggers (`R3`)** caught with zero untrusted execution (`go_cgo_possible_native_bridge: 37`, `rust_build_rs: 28`, `gradle_imperative: 25`, `zig_comptime: 21`, `rust_proc_macro: 6`, `kernel_kbuild: 6`, `hdl_global_macro: 4`, `go_cgo_opaque_c_dep: 3`).
- **Cross-OS bugs caught & fixed live (Windows NTFS vs. Linux ext4):**
  - `HistoryTest/` CRLF→LF SHA-256 chain break → canonical LF writes + `.gitattributes` `eol=lf`.
  - `pub-pure-bash` passed MSYS2 `sh` on Windows, failed Debian `dash` on Linux → routed to `bash -n`.
  - Windows `shutil.which("bash")` picked `C:\WINDOWS\system32\bash.EXE` (WSL stub) breaking Win paths → skipped stub in favor of Git Bash / MSYS2 (`12/12` showcase pass!).
  - `lpil/wisp` (`?`) and `TG9541/stm8ef` (`>`) fail NTFS checkout; **both verified clean on Linux ext4**.
  - **WSL2 `9p` bridge tax measured (`482` repos):** `26.08 s` native Win NTFS vs. `198.90 s` WSL2 `/mnt/a` (**`7.63×` slower**) with `100%` bit-for-bit parity.

### `bv2emit.py` Cold / Warm Snapshot (`Win11` vs. `ubuntu-latest`)
| Target | Emit ms | Windows Cold / Warm ms | Linux Cold / Warm ms | Neg Trap (Win / Linux) |
|---|---:|---|---|---|
| `c` (`clang -Werror`) | `0.10` | `185.5 / 167.0` | `44.5 / 43.1` | `1` / `1` |
| `cpp` (`clang++ -Werror`) | `0.07` | `712.8 / 740.2` | `256.4 / 249.1` | `3` / `-6` (`SIGABRT`) |
| `rust` (`rustc -D warnings`) | `0.11` | `390.1 / 318.6` | `52.4 / 52.3` | `101` / `101` |
| `go` (`go run`) | `0.07` | `839.6 / 307.5` | `94.7 / 34.7` | `1` / `1` |
| `ts` (`node`) | `0.15` | `88.3 / 91.3` | `49.6 / 49.4` | `1` / `1` |
| `python` | `0.15` | `41.5 / 39.1` | `9.2 / 7.7` | `1` / `1` |
| `csharp` (`dotnet`) | `0.17` | `3674.3 / 1836.1` (`net10.0`) | `1947.4 / 1285.8` (`net11.0`) | `3762504530` / `134` |
| `sql` (`sqlite3`) | `0.05` | `14.1 / 9.1` | `1.8 / 1.3` | — |
| `glsl` (`glslang+spirv-val`) | `0.08` | `145.1 / 124.3` | `61.2 / 58.6` | — |
| `llvm_ir` (`llvm-as`) | `0.21` | `48.9 / 21.8` | `10.9 / 9.2` | — |
| `x86_64_asm` (`GNU as`) | `0.16` | `29.7 / 18.1` | `1.5 / 1.4` | — |

---

## Route C: How `nexus-blood` and `nexus-polycc` Work Together

| Layer | Repository | Role |
|---|---|---|
| **Polyglot authoring, workspace setup, shadow export, LLM API, debug & audit** | **`nexus-blood`** (this repo) | `.bv2` → `BV2-IR v1` → 20 targets, `workspace_setup` v3, `shadow_workspace`, `bv2_llm_api` (incl. `--sandbox-only`), `bv2_debug` v2 (`i32`/`i53`/`i64` + 6 targets), `foreign_extract` (7 ecosystems), `adapter_stamp` |
| **Fast C/C++/GPU dev-check, `compile_commands.json` & SARIF 2.1.0 gate** | [`nexus-polycc`](https://github.com/Shatoshinakamoto/nexus-polycc) | 34 compiler/ABI profiles (`25/25` experimental `dev_check_only: true`), `sarif_gate`, `PE/COFF` & `ELF64` ABI smokes, Wave 3 `656`-repo `22/22` C parity & `18/21` C++17 pass, gated `release.yml` |
| **Decentralized routing, dedup & Route C governor** | [`nexus-router`](https://github.com/Shatoshinakamoto/nexus-router) | `POST /v1/nexus/route-c/governor`, `11.86×` `sliceDiagnosticsTopK`, `1.54×` `deduplicateNexusCatalog`, `59.8–63.6 MiB` idle RSS |
| **Production release builds** | `Clang` / `GCC` / `MSVC` / `rustc` / `go` / `tsc` | **Hard rule:** experimental fast-check backends and `"sandbox_verified_only"` outputs are blocked from release artifact slots |

---

## Credits, Honest Comparison & Remaining Gaps

- **Fork Provenance (`nexus-blood` ← `anomalyco/blood`):** Forked from [`anomalyco/blood`](https://github.com/anomalyco/blood) branch `dev` at exact commit [`3f2e6966c17e10f5c7b2ccffbc99880959883ffc`](https://github.com/anomalyco/blood/commit/3f2e6966c17e10f5c7b2ccffbc99880959883ffc) (`2026-12-31T12:36:33Z`, `"test(mcp): deduplicate tasks and subscriptions tests (#13768)"`; post-`v0.0.19` release seed [`2d107f137191b2c89b36998034017627a48fbf34`](https://github.com/anomalyco/blood/commit/2d107f137191b2c89b36998034017627a48fbf34)). First fork commit on `Shatoshinakamoto/nexus-blood` (`dev`): [`96f82269a717431894487a63c28b14c72a6c06f1`](https://github.com/Shatoshinakamoto/nexus-blood/commit/96f82269a717431894487a63c28b14c72a6c06f1) (`2026-12-31T07:41:46-05:00`).
- **Upstream [`anomalyco/blood`](https://github.com/anomalyco/blood)** ([MIT](LICENSE), Copyright (c) 2026 Anomaly) — original Blood compiler, effect system, `bsqlite`, `ui`, property testing, and `verify` model checker (`~0.2 s` incremental check and `25%–27%` smaller gzipped Wasm vs Rust reported upstream). **Verified gaps where upstream fell short of full-stack polyglot claims:** early pre-alpha with documented ownership-checker gaps, unaudited pure-Blood crypto/TLS (`crypto.awslc` recommended), experimental Windows support, `ui` lists macOS/Linux only, `blood lint --fix` review issue `#4980`, and single-language focus without automatic polyglot shadow workspaces or built-in LLM SARIF/sandbox handoff APIs.
- **Upstream [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc)** (MIT + runtime exception, Copyright (c) 2026 Rysana, Inc.) — design reference for fast-check C23/C++23 architecture (`"FTLC"` trademark respected; sibling fork named `nexus-polycc`).
- **Deep Audits & Docs:**
  - [`docs/HISTORYTEST-AUDIT-AND-HARDENING.md`](docs/HISTORYTEST-AUDIT-AND-HARDENING.md) — every failure across prior runs + permanent fixes
  - [`docs/CORPUS-WAVE2-SUMMARY.md`](docs/CORPUS-WAVE2-SUMMARY.md) & [`docs/CORPUS-WAVE2-CITATIONS.md`](docs/CORPUS-WAVE2-CITATIONS.md) — all **`656`** repo citations, SHAs & license hashes
  - [`docs/BLOODV2-MASTER-PLAN.md`](docs/BLOODV2-MASTER-PLAN.md) — `BV2-ENT-01..20` enterprise roadmap & Section-7 specialized languages
  - [`docs/bv2-llms.txt`](docs/bv2-llms.txt) — offline compact sheet for coding LLMs
  - Full 19-risk Route C Pass-2 Audit (`B1..B12` + `R1..R7`, IEEE-754, GC/drop timing, async cancellation, NTFS/Unicode, supply chain, reproducible builds, debug-info impedance, `arena.ai` sandbox limits) lives in `Nexus-Mono-Repo/docs/roadmap/project-plans/ROUTE-C-SECOND-PASS-AUDIT-AND-LLM-API-SPEC.md`.
- **Executing LLM Agent Credit:** Test runs, harness engineering, cross-OS bug fixes, optimization passes, and documentation prepared with **Antigravity (Google DeepMind) — Gemini session**.
- **What we do NOT claim yet:** `0` targets are production-certified; `BV2-IR v1` covers pure bounded numeric/guard logic (`BV2-IR v2` for structs/loops/strings/floats/full-repo transpilation is tracked in `BV2-ENT-09`); `zig`/`wgsl`/`wat` lack host compiler execution on these runners (`BV2-ENT-10`); live OS/CDP compositor GUI testing requires an attached browser/desktop adapter (`gui_debug_session` uses mock/virtual drivers in unit tests); and `blood init` / `blood debug` compiled binary integration awaits future Rust/Blood compiler milestones.

---

<details>
<summary><strong>Upstream <code>anomalyco/blood</code> Documentation & Packages Reference</strong></summary>

Original Blood compiler directories remain intact in this fork:
- [`examples/`](examples/README.md) · [`apps/`](apps/) (`bgrep`, `bfd`, `bjq`) · [`std/`](std/) · [`pkg/`](pkg/) (`ui`, `tui`, `sql`, `bsqlite`, `http`, `grpc`, `crypto.awslc`, `tls.awslc`, `verify`, compression, data formats) · [`editors/`](editors/README.md) · [`docs/guide/`](docs/guide/README.md) · [`docs/windows-bootstrap.md`](docs/windows-bootstrap.md) · [`.github/SECURITY.md`](.github/SECURITY.md).
- For real apps using upstream Blood packages, always prefer `crypto.awslc` / `tls.awslc` (audited AWS-LC) over `crypto.Unaudited` / `tls.Unaudited`.

</details>

## License

MIT — see [`LICENSE`](LICENSE). External corpus repositories are cloned strictly into git-ignored local temp folders for read-only verification and are never redistributed in this repository.
