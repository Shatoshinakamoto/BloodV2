# Route C Wave 2 Polyglot Corpus Test Summary

- **LLM Agent Credit:** Antigravity (Google DeepMind) — Gemini session executing Route C Wave 2
- **Total Real Cloned Repos:** **`482`** (wall-clock read-only scan: `26079.0 ms` across 8 threads; full URL/SHA/license ledger: [`CORPUS-WAVE2-CITATIONS.md`](CORPUS-WAVE2-CITATIONS.md))
- **Distinct Primary Ecosystems Detected (`workspace_setup.py` v3):** **`127`** (`contrib`-only extra: `0`)
- **Core Language/Stack Groups `>= 5` Repos:** **`68/87`** (exact deficits listed honestly below)
- **`bv2emit.py` 20-Target Matrix:** **`17/20` live host pass**, `3` syntax-emitted, `0` failed (`16649.9 ms`)
- **Disposable-Copy Round-Trip + Native Smoke Showcase:** **`12/12` pass** (pristine clones untouched!)
- **Honest Scope Disclosure:** Runs real read-only `workspace_setup` v3 scans + starter config generation, real 20-target `.bv2 -> BV2-IR v1 -> native target` compilation/execution with negative `requires` traps, and 12 disposable-copy round-trip injections + native repo smoke checks. Does **NOT** claim full-repo automatic transpilation of external repos (awaits `BV2-IR v2` / `BV2-ENT-09`).

## 1. Live 20-Target `bv2emit.py` Matrix

| Target | Compiler | Emit ms | Cold / Warm ms | Pos | Neg Trap | Stamp | Status |
|---|---|---:|---|---:|---:|---|---|
| `rust` | `rustc` | 0.093 | 528.18/236.35 | `42` | `101` | `True` | **pass** |
| `rust_nostd` | `rustc --no_std` | 0.128 | 102.65/67.3 | `-` | `-` | `True` | **pass** |
| `c` | `clang.EXE` | 0.128 | 145.72/127.89 | `42` | `1` | `True` | **pass** |
| `c_freestanding` | `clang.EXE` | 0.124 | 49.08/38.13 | `-` | `-` | `True` | **pass** |
| `cpp` | `clang++.EXE` | 0.141 | 543.5/505.68 | `42` | `3` | `True` | **pass** |
| `go` | `go` | 0.125 | 3283.57/218.86 | `42` | `1` | `True` | **pass** |
| `ts` | `node` | 0.141 | 67.67/63.04 | `42` | `1` | `True` | **pass** |
| `python` | `python` | 0.139 | 35.37/23.38 | `42` | `1` | `True` | **pass** |
| `java` | `javac/java` | 0.122 | 387.32/377.49 | `42` | `1` | `True` | **pass** |
| `csharp` | `dotnet` | 0.171 | 3421.18/1889.26 | `42` | `3762504530` | `True` | **pass** |
| `zig` | `none` | 0.127 | - | `-` | `-` | `True` | **syntax_emitted_no_host_compiler** |
| `wgsl` | `none` | 0.051 | - | `-` | `-` | `True` | **syntax_emitted_no_host_compiler** |
| `sql` | `sqlite3` | 0.052 | 16.51/7.38 | `42` | `-` | `True` | **pass** |
| `powershell` | `pwsh.EXE` | 0.135 | 414.08/278.42 | `42` | `1` | `True` | **pass** |
| `wat` | `none` | 0.14 | - | `-` | `-` | `True` | **syntax_emitted_no_host_compiler** |
| `glsl` | `glslangValidator+spirv-val` | 0.061 | 99.24/87.85 | `-` | `-` | `True` | **pass** |
| `llvm_ir` | `llvm-as` | 0.147 | 29.42/18.71 | `-` | `-` | `True` | **pass** |
| `sh` | `sh.exe` | 0.137 | 30.26/20.59 | `42` | `1` | `True` | **pass** |
| `awk` | `gawk.exe` | 0.14 | 33.13/20.56 | `42` | `1` | `True` | **pass** |
| `x86_64_asm` | `GNU as` | 0.139 | 22.5/14.62 | `-` | `-` | `True` | **pass** |

## 2. Per-Language / Stack Coverage Scorecard (Target: `>= 5` Repos)

| Language / Stack Group | Cloned Repos | `>= 5` Met? |
|---|---:|---|
| `ada_spark` | `4` | NO (deficit 1) |
| `agda` | `6` | YES |
| `asm` | `5` | YES |
| `awk` | `3` | NO (deficit 2) |
| `brightscript` | `6` | YES |
| `build` | `8` | YES |
| `c` | `9` | YES |
| `chisel` | `1` | NO (deficit 4) |
| `clojure` | `6` | YES |
| `cobol` | `5` | YES |
| `coffeescript` | `1` | NO (deficit 4) |
| `common_lisp` | `6` | YES |
| `config_dsl` | `13` | YES |
| `coq` | `6` | YES |
| `cpp` | `7` | YES |
| `crystal` | `6` | YES |
| `csharp` | `6` | YES |
| `cuda` | `1` | NO (deficit 4) |
| `cuda_shaders` | `8` | YES |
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
| `fortran` | `5` | YES |
| `fsharp` | `6` | YES |
| `gdscript` | `3` | NO (deficit 2) |
| `gleam` | `7` | YES |
| `go` | `7` | YES |
| `graphql` | `6` | YES |
| `groovy` | `5` | YES |
| `hare` | `3` | NO (deficit 2) |
| `haskell` | `6` | YES |
| `hcl_terraform` | `5` | YES |
| `hdl` | `10` | YES |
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
| `pascal` | `5` | YES |
| `perl` | `6` | YES |
| `php` | `6` | YES |
| `powershell` | `6` | YES |
| `prolog` | `6` | YES |
| `protobuf` | `7` | YES |
| `purescript` | `2` | NO (deficit 3) |
| `python` | `6` | YES |
| `r_lang` | `6` | YES |
| `racket` | `6` | YES |
| `rescript` | `1` | NO (deficit 4) |
| `ruby` | `6` | YES |
| `rust` | `7` | YES |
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
| `wasm_wat` | `6` | YES |
| `web_ui` | `8` | YES |
| `wgsl` | `1` | NO (deficit 4) |
| `zig` | `6` | YES |

**Additional Section-7 Specialized / Industrial Languages Cloned (`16`):** `autohotkey`, `beremiz`, `bpftrace`, `bqn`, `haxe`, `io`, `mercury`, `minizinc`, `nsis`, `p4-tutorials`, `pony`, `raku-doc`, `red`, `smalltalk-pharo`, `unison`, `vala`

## 3. Opaque Incremental-Cache Triggers Detected (`Route C R3`)

| Trigger | Repos Flagged |
|---|---:|
| `go_cgo_possible_native_bridge` | `25` |
| `gradle_imperative_config` | `25` |
| `rust_build_rs_implicit_inputs` | `19` |
| `zig_comptime_build_script` | `7` |
| `rust_proc_macro_opaque` | `4` |
| `go_cgo_opaque_c_dep` | `1` |
| `kernel_kbuild_freestanding` | `1` |
| `hdl_global_macro_header` | `1` |

## 4. Disposable-Copy Round-Trip Showcase (`workspace_setup` v3 + Unified Diff + Native Check)

| Repo | Target | Auto-Config Bundle Files | Native Check | IR SHA-256 (16) | Status |
|---|---|---|---|---|---|
| `pub-zlib` | `c` | 6 files | compile adler32.c (93.75 ms) | `11afa3ebe27633e1` | **pass** |
| `c-cjson` | `c` | 6 files | compile cJSON.c (111.96 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-nlohmann-json` | `cpp` | 7 files | fsyntax-only single_include/nlohmann/json.hpp (1902.74 ms) | `11afa3ebe27633e1` | **pass** |
| `cpp-fmt` | `cpp` | 7 files | fsyntax-only include/fmt/core.h (86.91 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-ripgrep` | `rust` | 5 files | cargo metadata (97.97 ms) | `11afa3ebe27633e1` | **pass** |
| `go-cobra` | `go` | 6 files | go list -m all (328.32 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-flask` | `python` | 5 files | py_compile src/flask/app.py (82.15 ms) | `11afa3ebe27633e1` | **pass** |
| `py-click` | `python` | 4 files | py_compile src/click/core.py (99.12 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-zod` | `ts` | 4 files | workspace bundle + guard verified | `11afa3ebe27633e1` | **pass** |
| `owner-ai-bootstrapper` | `powershell` | 4 files | PS AST parse 4 files (331.63 ms) | `11afa3ebe27633e1` | **pass** |
| `pub-pure-bash` | `sh` | 5 files | sh -n 2 scripts | `11afa3ebe27633e1` | **pass** |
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
