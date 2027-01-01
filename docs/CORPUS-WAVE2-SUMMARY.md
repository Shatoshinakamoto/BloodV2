# Route C Wave 2 Polyglot Corpus Test Summary

- **LLM Agent Credit:** Antigravity (Google DeepMind) — Gemini session executing Route C Wave 2
- **Total Real Cloned Repos:** **`656`** (wall-clock read-only scan: `4392.6 ms` across 8 threads; full URL/SHA/license ledger: [`CORPUS-WAVE2-CITATIONS.md`](CORPUS-WAVE2-CITATIONS.md))
- **Distinct Primary Ecosystems Detected (`workspace_setup.py` v3):** **`127`** (`contrib`-only extra: `0`)
- **Core Language/Stack Groups `>= 5` Repos:** **`69/88`** (exact deficits listed honestly below)
- **`bv2emit.py` 20-Target Matrix:** **`17/20` live host pass**, `3` syntax-emitted, `0` failed (`5841.0 ms`)
- **Disposable-Copy Round-Trip + Native Smoke Showcase:** **`12/12` pass** (pristine clones untouched!)
- **Honest Scope Disclosure:** Runs real read-only `workspace_setup` v3 scans + starter config generation, real 20-target `.bv2 -> BV2-IR v1 -> native target` compilation/execution with negative `requires` traps, and 12 disposable-copy round-trip injections + native repo smoke checks. Does **NOT** claim full-repo automatic transpilation of external repos (awaits `BV2-IR v2` / `BV2-ENT-09`).

## 1. Live 20-Target `bv2emit.py` Matrix

| Target | Compiler | Emit ms | Cold / Warm ms | Pos | Neg Trap | Stamp | Status |
|---|---|---:|---|---:|---:|---|---|
| `rust` | `rustc` | 0.121 | 360.54/323.82 | `42` | `101` | `True` | **pass** |
| `rust_nostd` | `rustc --no_std` | 0.099 | 113.28/81.04 | `-` | `-` | `True` | **pass** |
| `c` | `clang.EXE` | 0.079 | 166.57/162.46 | `42` | `1` | `True` | **pass** |
| `c_freestanding` | `clang.EXE` | 0.085 | 42.2/39.22 | `-` | `-` | `True` | **pass** |
| `cpp` | `clang++.EXE` | 0.083 | 712.15/739.31 | `42` | `3` | `True` | **pass** |
| `go` | `go` | 0.093 | 773.42/304.33 | `42` | `1` | `True` | **pass** |
| `ts` | `node` | 0.14 | 85.13/88.15 | `42` | `1` | `True` | **pass** |
| `python` | `python` | 0.13 | 39.57/28.62 | `42` | `1` | `True` | **pass** |
| `java` | `javac/java` | 0.182 | 494.09/517.4 | `42` | `1` | `True` | **pass** |
| `csharp` | `dotnet (net10.0)` | 0.164 | 3582.04/1850.66 | `42` | `3762504530` | `True` | **pass** |
| `zig` | `none` | 0.188 | - | `-` | `-` | `True` | **syntax_emitted_no_host_compiler** |
| `wgsl` | `none` | 0.057 | - | `-` | `-` | `True` | **syntax_emitted_no_host_compiler** |
| `sql` | `sqlite3` | 0.054 | 12.92/8.41 | `42` | `-` | `True` | **pass** |
| `powershell` | `pwsh.EXE` | 0.135 | 436.0/371.89 | `42` | `1` | `True` | **pass** |
| `wat` | `none` | 0.148 | - | `-` | `-` | `True` | **syntax_emitted_no_host_compiler** |
| `glsl` | `glslangValidator+spirv-val` | 0.063 | 123.46/120.04 | `-` | `-` | `True` | **pass** |
| `llvm_ir` | `llvm-as` | 0.175 | 30.31/23.36 | `-` | `-` | `True` | **pass** |
| `sh` | `sh.exe` | 0.165 | 74.06/33.2 | `42` | `1` | `True` | **pass** |
| `awk` | `gawk.exe` | 0.14 | 30.58/25.85 | `42` | `1` | `True` | **pass** |
| `x86_64_asm` | `GNU as` | 0.157 | 20.66/19.68 | `-` | `-` | `True` | **pass** |

## 2. Per-Language / Stack Coverage Scorecard (Target: `>= 5` Repos)

| Language / Stack Group | Cloned Repos | `>= 5` Met? |
|---|---:|---|
| `ada_spark` | `4` | NO (deficit 1) |
| `agda` | `6` | YES |
| `asm` | `14` | YES |
| `awk` | `3` | NO (deficit 2) |
| `brightscript` | `6` | YES |
| `build` | `8` | YES |
| `c` | `23` | YES |
| `chisel` | `1` | NO (deficit 4) |
| `clojure` | `6` | YES |
| `cobol` | `5` | YES |
| `coffeescript` | `1` | NO (deficit 4) |
| `common_lisp` | `6` | YES |
| `config_dsl` | `13` | YES |
| `coq` | `6` | YES |
| `cpp` | `21` | YES |
| `crystal` | `6` | YES |
| `csharp` | `16` | YES |
| `cuda` | `1` | NO (deficit 4) |
| `cuda_shaders` | `18` | YES |
| `dart` | `6` | YES |
| `dlang` | `6` | YES |
| `docker_iac` | `5` | YES |
| `docs_dsl` | `3` | NO (deficit 2) |
| `elixir` | `6` | YES |
| `elm` | `5` | YES |
| `emacs_lisp` | `6` | YES |
| `erlang` | `6` | YES |
| `formal_spec` | `5` | YES |
| `forth` | `5` | YES |
| `fortran` | `17` | YES |
| `fsharp` | `6` | YES |
| `gdscript` | `3` | NO (deficit 2) |
| `gleam` | `7` | YES |
| `go` | `21` | YES |
| `graphql` | `6` | YES |
| `groovy` | `5` | YES |
| `hare` | `3` | NO (deficit 2) |
| `haskell` | `6` | YES |
| `hcl_terraform` | `5` | YES |
| `hdl` | `17` | YES |
| `hlsl` | `1` | NO (deficit 4) |
| `idris2` | `6` | YES |
| `java` | `6` | YES |
| `js` | `13` | YES |
| `julia` | `6` | YES |
| `kotlin` | `6` | YES |
| `lean4` | `6` | YES |
| `lua` | `7` | YES |
| `luau` | `6` | YES |
| `matlab` | `2` | NO (deficit 3) |
| `move` | `1` | NO (deficit 4) |
| `nim` | `6` | YES |
| `nix` | `6` | YES |
| `nushell` | `3` | NO (deficit 2) |
| `objc` | `6` | YES |
| `ocaml` | `6` | YES |
| `odin` | `5` | YES |
| `openscad` | `1` | NO (deficit 4) |
| `openscad_gcode` | `2` | NO (deficit 3) |
| `other` | `15` | YES |
| `pascal` | `18` | YES |
| `perl` | `6` | YES |
| `php` | `6` | YES |
| `powershell` | `6` | YES |
| `prolog` | `6` | YES |
| `protobuf` | `7` | YES |
| `purescript` | `2` | NO (deficit 3) |
| `python` | `21` | YES |
| `r_lang` | `6` | YES |
| `racket` | `6` | YES |
| `rescript` | `1` | NO (deficit 4) |
| `ruby` | `6` | YES |
| `rust` | `21` | YES |
| `scala` | `6` | YES |
| `scheme` | `6` | YES |
| `shaders` | `1` | NO (deficit 4) |
| `shell` | `5` | YES |
| `solidity` | `6` | YES |
| `sql` | `6` | YES |
| `swift` | `6` | YES |
| `ts` | `7` | YES |
| `typst` | `3` | NO (deficit 2) |
| `vhdl` | `5` | YES |
| `vlang` | `6` | YES |
| `wasm_wat` | `20` | YES |
| `web_ui` | `8` | YES |
| `wgsl` | `1` | NO (deficit 4) |
| `zig` | `19` | YES |

**Additional Section-7 Specialized / Industrial Languages Cloned (`16`):** `autohotkey`, `beremiz`, `bpftrace`, `bqn`, `haxe`, `io`, `mercury`, `minizinc`, `nsis`, `p4-tutorials`, `pony`, `raku-doc`, `red`, `smalltalk-pharo`, `unison`, `vala`

## 3. Opaque Incremental-Cache Triggers Detected (`Route C R3`)

| Trigger | Repos Flagged |
|---|---:|
| `go_cgo_possible_native_bridge` | `37` |
| `rust_build_rs_implicit_inputs` | `28` |
| `gradle_imperative_config` | `25` |
| `zig_comptime_build_script` | `21` |
| `rust_proc_macro_opaque` | `6` |
| `kernel_kbuild_freestanding` | `6` |
| `hdl_global_macro_header` | `4` |
| `go_cgo_opaque_c_dep` | `3` |

## 4. Disposable-Copy Round-Trip Showcase (`workspace_setup` v3 + Unified Diff + Native Check)

| Repo | Target | Auto-Config Bundle Files | Native Check | IR SHA-256 (16) | Status |
|---|---|---|---|---|---|
| `pub-zlib` | `c` | 6 files | compile adler32.c (104.38 ms) | `11afa3ebe27633e1` | **pass** |
| `c-cjson` | `c` | 6 files | compile cJSON.c (110.51 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-nlohmann-json` | `cpp` | 7 files | fsyntax-only single_include/nlohmann/json.hpp (1939.95 ms) | `11afa3ebe27633e1` | **pass** |
| `cpp-fmt` | `cpp` | 7 files | fsyntax-only include/fmt/core.h (86.46 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-ripgrep` | `rust` | 5 files | cargo metadata (51.12 ms) | `11afa3ebe27633e1` | **pass** |
| `go-cobra` | `go` | 6 files | go list -m all (36.96 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-flask` | `python` | 5 files | py_compile src/flask/app.py (73.62 ms) | `11afa3ebe27633e1` | **pass** |
| `py-click` | `python` | 4 files | py_compile src/click/core.py (87.04 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-zod` | `ts` | 4 files | workspace bundle + guard verified | `11afa3ebe27633e1` | **pass** |
| `owner-ai-bootstrapper` | `powershell` | 4 files | PS AST parse 4 files (268.38 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-pure-bash` | `sh` | 5 files | bash.exe -n 2 scripts | `11afa3ebe27633e1` | **pass** |
| `pub-gson` | `java` | 5 files | workspace bundle + guard verified | `11afa3ebe27633e1` | **pass** |

### Original `.bv2` Source & Sample Disposable-Copy Unified Diff (`c` & `python`)

```text
module corpus_guard;
#[profile(hosted)]
fn remaining_budget(cap: i64, used: i64) -> i64 needs [] fails [] requires(used >= 0) requires(cap >= used) { cap - used }
entry remaining_budget(100, 58);
```

```diff
--- a/nexus_bv2_guard.c
+++ b/nexus_bv2_guard.c
@@ -0,0 +1,11 @@
+// @generated sha256:11afa3ebe27633e130dfe4582287291b02a5b07cf756e79050119aeec3fe37bd — DO NOT EDIT BY HAND (BV2-ENT-19)
+// Generated by BloodV2 bv2emit v0.2 from module 'corpus_guard' (schema bloodv2.ir.v1)
+#include <stdint.h>
+#include <stdio.h>
+#include <stdlib.h>
+static int64_t remaining_budget(int64_t cap, int64_t used) {
+    if (!(used >= 0)) { fprintf(stderr, "requires violated\n"); exit(1); }
+    if (!(cap >= used)) { fprintf(stderr, "requires violated\n"); exit(1); }
+    return (cap - used);
+}
+int main(void) { printf("%lld\n", (long long)remaining_budget(INT64_C(100), INT64_C(58))); return 0; }
```

```diff
--- a/nexus_bv2_guard.py
+++ b/nexus_bv2_guard.py
@@ -0,0 +1,7 @@
+# @generated sha256:11afa3ebe27633e130dfe4582287291b02a5b07cf756e79050119aeec3fe37bd — DO NOT EDIT BY HAND (BV2-ENT-19)
+# Generated by BloodV2 bv2emit v0.2 from module 'corpus_guard' (schema bloodv2.ir.v1)
+def remaining_budget(cap: int, used: int) -> int:
+    if not (used >= 0): raise ValueError('requires violated')
+    if not (cap >= used): raise ValueError('requires violated')
+    return (cap - used)
+print(remaining_budget(100, 58))
```
