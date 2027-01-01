# Route C Wave 1 Full Polyglot Corpus Test Summary

- **LLM Agent Credit:** Antigravity (Google DeepMind) — Gemini session executing Route C Wave 1 Full Polyglot Harness
- **Cloned Repos Tested:** `88` (`owner=12`, `public=76`, `distinct_ecosystems=70`)
- **`bv2emit.py` 20-Target Matrix:** **`17/20` live host pass**, `3` syntax-emitted (compiler not installed on host), `0` failed (`14165.0 ms` total)
- **Repo-Native Smokes Passed:** `12` (read-only host compilers/interpreters; zero untrusted script execution)
- **Repo `.bv2` Mapping:** `32` live-verified, `3` syntax-emitted, `53` planned Track B2–F emitters
- **Scope Disclosure:** Tests all real cloned repos (metadata, workspace_setup v2 across 50+ stacks, foreign_extract, repo-native smoke checks) plus a live 20-target `.bv2 -> BV2-IR v1 -> native target` round-trip guard matrix with `@generated sha256` stamps and unified diffs. Does NOT claim full-repo automatic transpilation of external repos (awaits BV2-IR v2 / BV2-ENT-09).

## 1. Live 20-Target `bv2emit.py` Round-Trip Matrix

| Target | Compiler / Validator | Emit ms | Cold / Warm ms | Pos | Neg Trap | Stamp | Status |
|---|---|---:|---|---:|---:|---|---|
| `rust` | `rustc` | 0.111 | 265.66/241.49 | `42` | `101` | `True` | **pass** |
| `rust_nostd` | `rustc --no_std` | 0.129 | 78.12/70.19 | `-` | `-` | `True` | **pass** |
| `c` | `clang.EXE` | 0.128 | 131.94/125.37 | `42` | `1` | `True` | **pass** |
| `c_freestanding` | `clang.EXE` | 0.12 | 33.14/30.97 | `-` | `-` | `True` | **pass** |
| `cpp` | `clang++.EXE` | 0.143 | 524.01/542.8 | `42` | `3` | `True` | **pass** |
| `go` | `go` | 0.127 | 593.05/229.26 | `42` | `1` | `True` | **pass** |
| `ts` | `node` | 0.128 | 68.86/64.44 | `42` | `1` | `True` | **pass** |
| `python` | `python` | 0.14 | 28.63/24.26 | `42` | `1` | `True` | **pass** |
| `java` | `javac/java` | 0.125 | 405.69/407.01 | `42` | `1` | `True` | **pass** |
| `csharp` | `dotnet` | 0.154 | 2166.55/1915.5 | `42` | `3762504530` | `True` | **pass** |
| `zig` | `none` | 0.144 | - | `-` | `-` | `True` | **syntax_emitted_no_host_compiler** |
| `wgsl` | `none` | 0.089 | - | `-` | `-` | `True` | **syntax_emitted_no_host_compiler** |
| `sql` | `sqlite3` | 0.098 | 11.79/7.88 | `42` | `-` | `True` | **pass** |
| `powershell` | `pwsh.EXE` | 0.142 | 338.63/318.35 | `42` | `1` | `True` | **pass** |
| `wat` | `none` | 0.166 | - | `-` | `-` | `True` | **syntax_emitted_no_host_compiler** |
| `glsl` | `glslangValidator+spirv-val` | 0.114 | 101.96/91.76 | `-` | `-` | `True` | **pass** |
| `llvm_ir` | `llvm-as` | 0.141 | 38.02/19.98 | `-` | `-` | `True` | **pass** |
| `sh` | `sh.exe` | 0.145 | 30.33/21.26 | `42` | `1` | `True` | **pass** |
| `awk` | `gawk.exe` | 0.146 | 33.03/20.66 | `42` | `1` | `True` | **pass** |
| `x86_64_asm` | `GNU as` | 0.136 | 22.23/14.27 | `-` | `-` | `True` | **pass** |

## 2. Full Corpus Matrix (`88` Real Cloned Repositories)

| Repo | Owner | Field | Stack | Commit | License | Scan ms | Detected Ecosystems | Opaque Triggers | `.bv2` Target | Smoke |
|---|---|---|---|---|---|---:|---|---|---|---|
| `owner-aegissapience-license` | Shatoshinakamoto | Legal / License | License / JS | `209f003cce81` | MIT | 0.69 | js_ts | - | `none` (skipped_no_emitter_yet) | - |
| `owner-ai-bootstrapper` | Shatoshinakamoto | DevOps / Automation | PowerShell | `308609dfc9f4` | none_found_at_root | 4.53 | powershell, python | - | `powershell` (pass) | **pass** (PS AST parse 6 files) |
| `owner-dblockbuster-electron` | Shatoshinakamoto | Desktop / Electron | JS / Electron | `8bf7c9264ca5` | GPL (external test only — never copied) | 7.28 | js_ts, shell | - | `ts` (pass) | - |
| `owner-godbox` | Shatoshinakamoto | Web / Tooling | JavaScript | `ecc6137ca5ed` | GPL (external test only — never copied) | 0.78 | js_ts | - | `ts` (pass) | - |
| `owner-johnnykins-blackbox` | Shatoshinakamoto | Web / Tooling | JavaScript | `066e4f9f0aa1` | GPL (external test only — never copied) | 0.83 | js_ts | - | `ts` (pass) | - |
| `owner-kernelpatch` | Shatoshinakamoto | OS / Kernel | C (Linux 6.12) | `833422c909ff` | Apache-2.0 | 54.72 | c_cpp, kernel, python, shell | kernel_kbuild_freestanding | `c_freestanding` (pass) | - |
| `owner-ledger-sqlite` | Shatoshinakamoto | Database / Ledger | JS / SQLite | `ee16c4ed3eab` | MIT | 1.52 | js_ts | - | `ts` (pass) | - |
| `owner-mcsmanager-react` | Shatoshinakamoto | Web / Panel UI | TS / React | `9b3cff3c7cde` | Apache-2.0 | 53.3 | js_ts, shell | - | `ts` (pass) | - |
| `owner-node-pkg-plugin` | Shatoshinakamoto | Build / Node Plugin | JavaScript | `3099abbb1e50` | MIT | 0.94 | js_ts | - | `ts` (pass) | - |
| `owner-nodejs-smart-ledger` | Shatoshinakamoto | Database / Ledger | JavaScript | `b9fdd6e375bb` | GPL (external test only — never copied) | 0.64 | js_ts | - | `ts` (pass) | - |
| `owner-streampal` | Shatoshinakamoto | Web / Streaming | JavaScript | `b3c3be02150a` | GPL (external test only — never copied) | 8.13 | js_ts | - | `ts` (pass) | - |
| `owner-streampal-roku` | Shatoshinakamoto | Embedded TV / Streaming | BrightScript | `fde9797271b9` | GPL (external test only — never copied) | 7.32 | brightscript, python | - | `none` (skipped_no_emitter_yet) | - |
| `pub-ada-spark` | tofgarion | Safety-Critical / Formal | Ada / SPARK | `2e4eb5a56e85` | none_found_at_root | 15.85 | ada_spark, c_cpp, python | - | `none` (skipped_no_emitter_yet) | - |
| `pub-agda-cubical` | agda | Formal / HoTT | Agda | `374ed7622f9f` | MIT | 75.7 | agda, haskell, nix, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-argu` | fsprojects | CLI / .NET FP | F# / .NET | `8dcad5bab1f4` | MIT | 4.94 | docker_iac, dotnet, fsharp, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-awesome-compose` | docker | Containers / DevOps | Dockerfile / Compose | `2fee7d3e736c` | unknown | 106.65 | docker_iac, dotnet, go, js_ts, jvm, php, python, rust, shell, sql | - | `none` (skipped_no_emitter_yet) | - |
| `pub-bazel-examples` | bazelbuild | Build / Monorepo | Bazel / Starlark | `51f2529d3262` | Apache-2.0 | 161.46 | bazel, c_cpp, go, js_ts, protobuf, python, rust, shell | go_cgo_possible_native_bridge, rust_build_rs_implicit_inputs | `none` (skipped_no_emitter_yet) | - |
| `pub-buf-examples` | bufbuild | RPC / Schema | Protobuf / gRPC | `6549c2e49af5` | Apache-2.0 | 147.41 | c_cpp, go, js_ts, jvm, kotlin, protobuf, python | go_cgo_possible_native_bridge, gradle_imperative_config | `none` (skipped_no_emitter_yet) | - |
| `pub-chisel-template` | chipsalliance | Hardware / Scala HDL | Chisel | `d14a40c7594c` | Unlicense/PD | 1.98 | jvm, scala | - | `none` (skipped_no_emitter_yet) | - |
| `pub-cl-ppcre` | edicl | Core / Common Lisp | Common Lisp | `a2ea581c23fd` | BSD | 1.96 | common_lisp, perl | - | `none` (skipped_no_emitter_yet) | - |
| `pub-clj-data-json` | clojure | Data / JVM Lisp | Clojure | `94463ffb5448` | EPL | 2.65 | clojure, jvm | - | `none` (skipped_no_emitter_yet) | - |
| `pub-cobol-course` | openmainframeproject | Enterprise / Legacy | COBOL | `780b1c9624e0` | unknown | 16.01 | cobol | - | `none` (skipped_no_emitter_yet) | - |
| `pub-coq-ext-lib` | coq-community | Formal / Proof Asst | Coq / Rocq | `28ecdc11175f` | BSD | 7.51 | c_cpp, coq, hdl, ocaml, python, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-crystal-shards` | crystal-lang | Pkg / Systems | Crystal | `f4595e712fb3` | Apache-2.0 | 7.5 | c_cpp, crystal, nix | - | `none` (skipped_no_emitter_yet) | - |
| `pub-dart-path` | dart-lang | Core / Cross-Platform | Dart | `7e3d5d872201` | BSD | 2.74 | dart | - | `none` (skipped_no_emitter_yet) | - |
| `pub-dlang-dub` | dlang | Build / Systems | D | `ef56c1d8f223` | MIT | 94.86 | c_cpp, dlang, js_ts, shaders, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-dx-headers` | microsoft | GPU / DirectX | HLSL / C++ | `364a2f4446b8` | MIT | 4.61 | c_cpp, cmake, meson | - | `cpp` (pass) | **pass** (fsyntax-only include/directx/dxgiformat.h) |
| `pub-elisp-dash` | magnars | Editor / Emacs Lisp | Emacs Lisp | `d746dd9edcb6` | GPL (external test only — never copied) | 1.5 | c_cpp, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-elixir-plug` | elixir-plug | Backend / BEAM | Elixir | `41d2f0f9b4e7` | Apache-2.0 | 7.04 | elixir, erlang | - | `none` (skipped_no_emitter_yet) | - |
| `pub-erlang-cowboy` | ninenines | Backend / Telecom | Erlang | `53853ad80647` | ISC | 20.68 | c_cpp, erlang | - | `none` (skipped_no_emitter_yet) | - |
| `pub-fastroute` | nikic | Backend / Routing | PHP | `7bf572c21c87` | BSD | 4.37 | c_cpp, php | - | `none` (skipped_no_emitter_yet) | - |
| `pub-flask` | pallets | Backend / Web API | Python | `49943b5a9441` | BSD | 11.12 | c_cpp, python, shell, sql | - | `python` (pass) | **pass** (py_compile 12 flask modules) |
| `pub-fpc-examples` | graemeg | Desktop / Legacy | Pascal | `111daa8b0b85` | LGPL (external test only) | 96.03 | js_ts, pascal, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-gleam-json` | gleam-lang | Backend / Typed BEAM | Gleam | `9792d8a5ec14` | Apache-2.0 | 1.58 | erlang, gleam, js_ts | - | `none` (skipped_no_emitter_yet) | - |
| `pub-graphql-js` | graphql | API / Schema | GraphQL / TS | `c26e00088bdc` | MIT | 30.08 | graphql, js_ts | - | `ts` (pass) | - |
| `pub-groovy` | apache | JVM / Scripting | Groovy | `a9eb99ced0e6` | none_found_at_root | 4.09 | jvm | gradle_imperative_config | `none` (skipped_no_emitter_yet) | - |
| `pub-gson` | google | Data / Serialization | Java | `e44a74aa3147` | Apache-2.0 | 7.15 | jvm, prolog, protobuf | - | `java` (pass) | - |
| `pub-harelang` | hshq | Systems / Minimal | Hare | `03a7abb3219c` | GPL (external test only — never copied) | 53.68 | asm, c_cpp, scala, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-hs-filepath` | haskell | Core / Pure FP | Haskell | `7ff721a296f9` | BSD | 3.71 | c_cpp, haskell, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-http-zig` | karlseguin | Web / Systems | Zig | `a62b4fcc5764` | MIT | 2.2 | c_cpp, zig | zig_comptime_build_script | `zig` (syntax_emitted_no_host_compiler) | - |
| `pub-idris2-elab` | stefan-hoeck | Formal / Dep Types | Idris 2 | `7e0258ef161b` | BSD | 3.76 | c_cpp, idris2 | - | `none` (skipped_no_emitter_yet) | - |
| `pub-jonesforth` | nornagon | Stack / OS Boot | Forth / ASM | `d97a25bb0b06` | none_found_at_root | 1.11 | asm, c_cpp, fortran | - | `x86_64_asm` (pass) | - |
| `pub-json-fortran` | jacobwilliams | HPC / Scientific | Fortran | `4b69403eb36f` | MIT | 6.38 | c_cpp, cmake, dotnet, fortran | - | `none` (skipped_no_emitter_yet) | - |
| `pub-json-lua` | rxi | Embedded / Scripting | Lua | `dbf4b2dd2eb7` | MIT | 1.28 | lua, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-julia-json` | JuliaIO | Scientific / Data | Julia | `c765e50ae1e0` | MIT | 3.36 | julia | - | `none` (skipped_no_emitter_yet) | - |
| `pub-khronos-glsl` | KhronosGroup | GPU / Shaders | GLSL | `0ff7b3aaa040` | none_found_at_root | 12.25 | c_cpp, js_ts, python, ruby, shaders | - | `glsl` (pass) | - |
| `pub-lazy-nvim` | folke | Editor / Plugin | Neovim Lua | `bd97f99410c0` | Apache-2.0 | 18.47 | lua | - | `none` (skipped_no_emitter_yet) | - |
| `pub-lean-std` | leanprover-community | Formal / Proof Asst | Lean 4 | `2aa3f12d3043` | Apache-2.0 | 16.98 | docker_iac, lean4, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-llm-c` | karpathy | AI / LLM Training | CUDA / C | `f1e2ace65149` | MIT | 5.32 | c_cpp, cuda, python, shell | - | `c` (pass) | fail (fsyntax-only llmc/tokenizer.h) |
| `pub-luau` | luau-lang | Game / Sandbox VM | Luau / C++ | `658989e5a686` | MIT | 78.25 | c_cpp, cmake, lua, luau, protobuf, python, shell | - | `cpp` (pass) | **pass** (fsyntax-only Common/include/Luau/Common.h) |
| `pub-mantle` | Mantle | Apple / Model Lib | Objective-C | `2a8e2123a393` | MIT | 4.88 | c_cpp, objc, swift | - | `c` (pass) | - |
| `pub-meson` | mesonbuild | Build / Meta | Meson / Python | `dda4e11cb595` | Apache-2.0 | 427.89 | asm, c_cpp, cmake, cuda, dlang, dotnet, fortran, hdl, js_ts, jvm, meson, objc, powershell, protobuf, python, rust, shell, swift | rust_proc_macro_opaque | `python` (pass) | - |
| `pub-mojolicious` | mojolicious | Backend / Web | Perl | `81ef15b0a9b3` | unknown | 20.55 | js_ts, perl | - | `none` (skipped_no_emitter_yet) | - |
| `pub-move-examples` | nlyrthiia | Smart Contracts | Move | `479735e5b95b` | none_found_at_root | 2.01 | js_ts | - | `none` (skipped_no_emitter_yet) | - |
| `pub-newtonsoft-json` | JamesNK | Data / Serialization | C# / .NET | `aa5337a19beb` | MIT | 43.31 | dotnet, powershell | - | `csharp` (pass) | - |
| `pub-nimble` | nim-lang | Pkg / Systems | Nim | `295187b772b4` | BSD | 62.23 | nim, powershell, python, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-ninja` | ninja-build | Build / Native | Ninja / CMake / C++ | `c81aa3f9d465` | Apache-2.0 | 8.57 | c_cpp, cmake, ninja, python, shell | - | `cpp` (pass) | **pass** (fsyntax-only src/util.cc) |
| `pub-nix-templates` | NixOS | Build / Reproducible | Nix | `3348e5b68b7a` | MIT | 29.45 | c_cpp, dotnet, fsharp, go, haskell, js_ts, nix, python, ruby, rust | go_cgo_possible_native_bridge | `none` (skipped_no_emitter_yet) | - |
| `pub-nlohmann-json` | nlohmann | Systems / Header Lib | C++17/20 | `e6074a6306c7` | MIT | 56.7 | bazel, c_cpp, cmake, cuda, js_ts, meson, python, shell, swift | - | `cpp` (pass) | **pass** (compile+run json.hpp) |
| `pub-nu-scripts` | nushell | DevOps / Modern Shell | Nushell | `11bc9b05eb62` | MIT | 103.93 | nushell, python, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-ocaml-yojson` | ocaml-community | Data / ML FP | OCaml | `5b7820011155` | BSD | 16.2 | c_cpp, ocaml | - | `none` (skipped_no_emitter_yet) | - |
| `pub-odin-examples` | odin-lang | Game / Systems | Odin | `494a2699055b` | none_found_at_root | 27.05 | c_cpp, js_ts, odin, shaders, shell, wgsl | - | `none` (skipped_no_emitter_yet) | - |
| `pub-okio` | square | Systems / I/O | Kotlin | `0ad572ba4029` | Apache-2.0 | 25.52 | c_cpp, js_ts, jvm, kotlin, prolog, shell | gradle_imperative_config | `none` (skipped_no_emitter_yet) | - |
| `pub-ollama` | ollama | AI / LLM Inference | Go / CGo | `f612236ef149` | MIT | 95.27 | c_cpp, cmake, docker_iac, go, js_ts, objc, powershell, python, shell, sql | go_cgo_possible_native_bridge | `go` (pass) | **pass** (go list -m all) |
| `pub-onetrueawk` | onetrueawk | Text / POSIX Tool | AWK / C | `72e9b56caddb` | unknown | 12.9 | awk, c_cpp, fortran, pascal, perl | - | `awk` (pass) | **pass** (gawk files found (4)) |
| `pub-openscad-mcad` | openscad | CAD / 3D Modeling | OpenSCAD | `bd0a7ba3f042` | none_found_at_root | 2.08 | openscad, python | - | `none` (skipped_no_emitter_yet) | - |
| `pub-openzeppelin` | OpenZeppelin | Smart Contracts | Solidity | `db61a2b40d61` | MIT | 54.96 | c_cpp, js_ts, shell, solidity | - | `none` (skipped_no_emitter_yet) | - |
| `pub-os-tutorial` | cfenollosa | OS / Bare-Metal | x86 ASM / C | `8002382ee56f` | BSD | 15.52 | asm, c_cpp | - | `x86_64_asm` (pass) | - |
| `pub-picorv32` | YosysHQ | Hardware / RISC-V | Verilog | `ef203c2b0a3f` | ISC | 11.06 | asm, c_cpp, hdl, nix, python, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-pure-bash` | dylanaraps | DevOps / Shell | Bash / POSIX sh | `8c19d0b482b0` | MIT | 1.45 | shell | - | `sh` (pass) | **pass** (sh -n 2 scripts) |
| `pub-r-cli` | r-lib | Data / Stats CLI | R | `de03c6ce8b34` | unknown | 21.61 | c_cpp, r_lang | - | `none` (skipped_no_emitter_yet) | - |
| `pub-racket-json` | racket | Web / Racket | Racket | `5df03cf1b343` | LGPL (external test only) | 6.72 | c_cpp, js_ts, racket, shell | - | `none` (skipped_no_emitter_yet) | - |
| `pub-racket-srfi1` | srfi | Core / Scheme | Scheme | `72442d678961` | none_found_at_root | 1.04 | scheme | - | `none` (skipped_no_emitter_yet) | - |
| `pub-raylib` | raysan5 | Game Dev / Graphics | C | `2a87b533f519` | Zlib | 44.41 | c_cpp, cmake, dotnet, lua, meson, objc, shell, zig | zig_comptime_build_script | `c` (pass) | **pass** (fsyntax-only src/raylib.h) |
| `pub-ripgrep` | BurntSushi | Systems / CLI Search | Rust | `496a9db8afad` | MIT | 21.63 | lua, ruby, rust, shell | rust_build_rs_implicit_inputs | `rust` (pass) | **pass** (cargo metadata --no-deps) |
| `pub-sinatra` | sinatra | Backend / Web DSL | Ruby | `2e3f79139154` | MIT | 13.51 | ruby | - | `none` (skipped_no_emitter_yet) | - |
| `pub-sqlfluff` | sqlfluff | Data / SQL Lint | SQL / Python | `a3d24f1f2c35` | MIT | 648.95 | c_cpp, docker_iac, js_ts, python, rust, sql | rust_build_rs_implicit_inputs | `sql` (pass) | - |
| `pub-swift-argparser` | apple | CLI / Apple | Swift | `56a2bc5f22e0` | Apache-2.0 | 16.86 | c_cpp, cmake, shell, swift | - | `none` (skipped_no_emitter_yet) | - |
| `pub-swipl-http` | SWI-Prolog | Logic / Web | Prolog | `d301a7d01314` | none_found_at_root | 4.72 | c_cpp, cmake, js_ts, perl | - | `none` (skipped_no_emitter_yet) | - |
| `pub-tf-s3` | terraform-aws-modules | Cloud / IaC | HCL / Terraform | `65413ddedcd5` | Apache-2.0 | 8.47 | hcl_terraform | - | `none` (skipped_no_emitter_yet) | - |
| `pub-typst-templates` | typst | Docs / Typesetting | Typst | `f9eaec673858` | MIT | 4.43 | typst | - | `none` (skipped_no_emitter_yet) | - |
| `pub-upickle` | com-lihaoyi | Data / Serialization | Scala | `87e0b24b8c81` | MIT | 16.45 | jvm, scala | - | `none` (skipped_no_emitter_yet) | - |
| `pub-vlang-vab` | vlang | Mobile / Systems | V | `fe4c3b4701ae` | MIT | 5.78 | vlang | - | `none` (skipped_no_emitter_yet) | - |
| `pub-vunit` | VUnit | Hardware / Verification | VHDL / Python | `5d6ff35471fc` | none_found_at_root | 46.53 | hdl, python, shell, vhdl | hdl_global_macro_header | `none` (skipped_no_emitter_yet) | - |
| `pub-wasm-testsuite` | WebAssembly | Runtime / WebAssembly | WASM / WAT | `8e2554a5363c` | Apache-2.0 | 10.31 | python, shell, wasm_wat | - | `wat` (syntax_emitted_no_host_compiler) | - |
| `pub-webgpu-samples` | webgpu | GPU / WebGPU | WGSL / TS | `e040ec1a20db` | BSD | 18.32 | js_ts, python, wgsl | - | `wgsl` (syntax_emitted_no_host_compiler) | - |
| `pub-zlib` | madler | Systems / Compression | C | `3a4e51569cbd` | Zlib | 13.05 | ada_spark, asm, bazel, c_cpp, cmake, dotnet, pascal, shell | - | `c` (pass) | **pass** (compile adler32.c) |
| `pub-zod` | colinhacks | Web / Schema Validation | TypeScript | `43ef1883df72` | MIT | 22.95 | js_ts, shell | - | `ts` (pass) | - |

## 3. Original `.bv2` Guard Module & Sample Unified Diff

```text
module corpus_guard;
#[profile(hosted)]
fn remaining_budget(cap: i64, used: i64) -> i64 needs [] fails [] requires(used >= 0) requires(cap >= used) { cap - used }
entry remaining_budget(100, 58);
```

```diff
--- /dev/null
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

```rust
// @generated sha256:11afa3ebe27633e130dfe4582287291b02a5b07cf756e79050119aeec3fe37bd — DO NOT EDIT BY HAND (BV2-ENT-19)
// Generated by BloodV2 bv2emit v0.2 from module 'corpus_guard' (schema bloodv2.ir.v1)
fn remaining_budget(cap: i64, used: i64) -> i64 {
    assert!(used >= 0, "requires violated");
    assert!(cap >= used, "requires violated");
    cap - used
}
fn main() { println!("{}", remaining_budget(100, 58)); }
```

## 4. Credits, Origin SHAs & License Hashes

All external repos cloned `--depth 1 --single-branch` strictly into git-ignored `contextGitIgnored/corpus-tests/`. Zero external licensed source code is committed into MIT-licensed `BloodV2` or `nexus-polycc`.

- `owner-aegissapience-license`: https://github.com/Shatoshinakamoto/AegisSapience-X11-License.git @ `209f003cce81` — license `LICENSE` (`MIT`, sha256 `edf078685aed...`)
- `owner-ai-bootstrapper`: https://github.com/Shatoshinakamoto/AI-Agent-Bootstrapper-v1.git @ `308609dfc9f4` — license `None` (`none_found_at_root`, sha256 `-...`)
- `owner-dblockbuster-electron`: https://github.com/Shatoshinakamoto/DBlockbuster-Electron-App.git @ `8bf7c9264ca5` — license `LICENSE` (`GPL (external test only — never copied)`, sha256 `34f3b6897999...`)
- `owner-godbox`: https://github.com/Shatoshinakamoto/GodBox.git @ `ecc6137ca5ed` — license `LICENSE` (`GPL (external test only — never copied)`, sha256 `a0ee746064b0...`)
- `owner-johnnykins-blackbox`: https://github.com/Shatoshinakamoto/johnnykins-blackbox.git @ `066e4f9f0aa1` — license `LICENSE` (`GPL (external test only — never copied)`, sha256 `09cc3c8ac6d2...`)
- `owner-kernelpatch`: https://github.com/Shatoshinakamoto/KernelPatch.git @ `833422c909ff` — license `LICENSE` (`Apache-2.0`, sha256 `a31ab4271be1...`)
- `owner-ledger-sqlite`: https://github.com/Shatoshinakamoto/Ledger-Sqlite.git @ `ee16c4ed3eab` — license `LICENSE` (`MIT`, sha256 `7a88f3183e33...`)
- `owner-mcsmanager-react`: https://github.com/Shatoshinakamoto/MCSManager-React.git @ `9b3cff3c7cde` — license `LICENSE` (`Apache-2.0`, sha256 `93ee32dd9c8b...`)
- `owner-node-pkg-plugin`: https://github.com/Shatoshinakamoto/node-pkg-plugin.git @ `3099abbb1e50` — license `LICENSE` (`MIT`, sha256 `7a88f3183e33...`)
- `owner-nodejs-smart-ledger`: https://github.com/Shatoshinakamoto/NodeJS-Smart-Ledger.git @ `b9fdd6e375bb` — license `LICENSE` (`GPL (external test only — never copied)`, sha256 `c38c8134397b...`)
- `owner-streampal`: https://github.com/Shatoshinakamoto/Streampal.git @ `b3c3be02150a` — license `LICENSE` (`GPL (external test only — never copied)`, sha256 `d5ae1fcc2ac9...`)
- `owner-streampal-roku`: https://github.com/Shatoshinakamoto/Streampal-Roku.git @ `fde9797271b9` — license `LICENSE` (`GPL (external test only — never copied)`, sha256 `d5ae1fcc2ac9...`)
- `pub-ada-spark`: https://github.com/tofgarion/spark-by-example.git @ `2e4eb5a56e85` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-agda-cubical`: https://github.com/agda/cubical.git @ `374ed7622f9f` — license `LICENSE` (`MIT`, sha256 `411fdac170a8...`)
- `pub-argu`: https://github.com/fsprojects/Argu.git @ `8dcad5bab1f4` — license `LICENSE.md` (`MIT`, sha256 `c1df03a13b00...`)
- `pub-awesome-compose`: https://github.com/docker/awesome-compose.git @ `2fee7d3e736c` — license `LICENSE` (`unknown`, sha256 `f4e7f373b9b9...`)
- `pub-bazel-examples`: https://github.com/bazelbuild/examples.git @ `51f2529d3262` — license `LICENSE.txt` (`Apache-2.0`, sha256 `3ddf9be5c28f...`)
- `pub-buf-examples`: https://github.com/bufbuild/buf-examples.git @ `6549c2e49af5` — license `LICENSE` (`Apache-2.0`, sha256 `867a18674440...`)
- `pub-chisel-template`: https://github.com/chipsalliance/chisel-template.git @ `d14a40c7594c` — license `LICENSE` (`Unlicense/PD`, sha256 `640514163b17...`)
- `pub-cl-ppcre`: https://github.com/edicl/cl-ppcre.git @ `a2ea581c23fd` — license `LICENSE` (`BSD`, sha256 `4857894d1aa6...`)
- `pub-clj-data-json`: https://github.com/clojure/data.json.git @ `94463ffb5448` — license `LICENSE` (`EPL`, sha256 `a843f9dd2904...`)
- `pub-cobol-course`: https://github.com/openmainframeproject/cobol-programming-course.git @ `780b1c9624e0` — license `LICENSE` (`unknown`, sha256 `ba7c744ded96...`)
- `pub-coq-ext-lib`: https://github.com/coq-community/coq-ext-lib.git @ `28ecdc11175f` — license `LICENSE` (`BSD`, sha256 `62b29c316c73...`)
- `pub-crystal-shards`: https://github.com/crystal-lang/shards.git @ `f4595e712fb3` — license `LICENSE` (`Apache-2.0`, sha256 `1eb85fc97224...`)
- `pub-dart-path`: https://github.com/dart-lang/path.git @ `7e3d5d872201` — license `LICENSE` (`BSD`, sha256 `84b15c476b46...`)
- `pub-dlang-dub`: https://github.com/dlang/dub.git @ `ef56c1d8f223` — license `LICENSE` (`MIT`, sha256 `e3b33188c3dd...`)
- `pub-dx-headers`: https://github.com/microsoft/DirectX-Headers.git @ `364a2f4446b8` — license `LICENSE` (`MIT`, sha256 `903df5512f7d...`)
- `pub-elisp-dash`: https://github.com/magnars/dash.el.git @ `d746dd9edcb6` — license `LICENSE` (`GPL (external test only — never copied)`, sha256 `230184f60bae...`)
- `pub-elixir-plug`: https://github.com/elixir-plug/plug.git @ `41d2f0f9b4e7` — license `LICENSE` (`Apache-2.0`, sha256 `c7f77ccde460...`)
- `pub-erlang-cowboy`: https://github.com/ninenines/cowboy.git @ `53853ad80647` — license `LICENSE` (`ISC`, sha256 `ca9eabb89ce4...`)
- `pub-fastroute`: https://github.com/nikic/FastRoute.git @ `7bf572c21c87` — license `LICENSE` (`BSD`, sha256 `557fcacd941a...`)
- `pub-flask`: https://github.com/pallets/flask.git @ `49943b5a9441` — license `LICENSE.txt` (`BSD`, sha256 `4631ec0db5fd...`)
- `pub-fpc-examples`: https://github.com/graemeg/fpGUI.git @ `111daa8b0b85` — license `LICENSE.txt` (`LGPL (external test only)`, sha256 `381526643428...`)
- `pub-gleam-json`: https://github.com/gleam-lang/json.git @ `9792d8a5ec14` — license `LICENCE` (`Apache-2.0`, sha256 `70f9d5a09282...`)
- `pub-graphql-js`: https://github.com/graphql/graphql-js.git @ `c26e00088bdc` — license `LICENSE` (`MIT`, sha256 `7aada73b2f12...`)
- `pub-groovy`: https://github.com/apache/groovy-examples.git @ `a9eb99ced0e6` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-gson`: https://github.com/google/gson.git @ `e44a74aa3147` — license `LICENSE` (`Apache-2.0`, sha256 `3ddf9be5c28f...`)
- `pub-harelang`: https://github.com/hshq/harelang.git @ `03a7abb3219c` — license `COPYING` (`GPL (external test only — never copied)`, sha256 `d59254c88832...`)
- `pub-hs-filepath`: https://github.com/haskell/filepath.git @ `7ff721a296f9` — license `LICENSE` (`BSD`, sha256 `1dd27d14ebfc...`)
- `pub-http-zig`: https://github.com/karlseguin/http.zig.git @ `a62b4fcc5764` — license `LICENSE` (`MIT`, sha256 `4cad828b9491...`)
- `pub-idris2-elab`: https://github.com/stefan-hoeck/idris2-elab-util.git @ `7e0258ef161b` — license `LICENSE` (`BSD`, sha256 `5e8c1580fa99...`)
- `pub-jonesforth`: https://github.com/nornagon/jonesforth.git @ `d97a25bb0b06` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-json-fortran`: https://github.com/jacobwilliams/json-fortran.git @ `4b69403eb36f` — license `LICENSE` (`MIT`, sha256 `3ec8ec99c627...`)
- `pub-json-lua`: https://github.com/rxi/json.lua.git @ `dbf4b2dd2eb7` — license `LICENSE` (`MIT`, sha256 `f2c7e5ea921f...`)
- `pub-julia-json`: https://github.com/JuliaIO/JSON.jl.git @ `c765e50ae1e0` — license `LICENSE.md` (`MIT`, sha256 `292ce84fd15d...`)
- `pub-khronos-glsl`: https://github.com/KhronosGroup/GLSL.git @ `0ff7b3aaa040` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-lazy-nvim`: https://github.com/folke/lazy.nvim.git @ `bd97f99410c0` — license `LICENSE` (`Apache-2.0`, sha256 `1eb85fc97224...`)
- `pub-lean-std`: https://github.com/leanprover-community/batteries.git @ `2aa3f12d3043` — license `LICENSE` (`Apache-2.0`, sha256 `1eb85fc97224...`)
- `pub-llm-c`: https://github.com/karpathy/llm.c.git @ `f1e2ace65149` — license `LICENSE` (`MIT`, sha256 `3cdff5c93621...`)
- `pub-luau`: https://github.com/luau-lang/luau.git @ `658989e5a686` — license `LICENSE.txt` (`MIT`, sha256 `efacc4c8dd70...`)
- `pub-mantle`: https://github.com/Mantle/Mantle.git @ `2a8e2123a393` — license `LICENSE.md` (`MIT`, sha256 `ef4f60885038...`)
- `pub-meson`: https://github.com/mesonbuild/meson.git @ `dda4e11cb595` — license `COPYING` (`Apache-2.0`, sha256 `cfc7749b96f6...`)
- `pub-mojolicious`: https://github.com/mojolicious/mojo.git @ `81ef15b0a9b3` — license `LICENSE` (`unknown`, sha256 `7cbc28fa201e...`)
- `pub-move-examples`: https://github.com/nlyrthiia/move-examples-gallery.git @ `479735e5b95b` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-newtonsoft-json`: https://github.com/JamesNK/Newtonsoft.Json.git @ `aa5337a19beb` — license `LICENSE.md` (`MIT`, sha256 `b98a397897ff...`)
- `pub-nimble`: https://github.com/nim-lang/nimble.git @ `295187b772b4` — license `LICENSE.txt` (`BSD`, sha256 `98009d8b5b3f...`)
- `pub-ninja`: https://github.com/ninja-build/ninja.git @ `c81aa3f9d465` — license `COPYING` (`Apache-2.0`, sha256 `815998e44f5c...`)
- `pub-nix-templates`: https://github.com/NixOS/templates.git @ `3348e5b68b7a` — license `COPYING` (`MIT`, sha256 `b191c1ceea95...`)
- `pub-nlohmann-json`: https://github.com/nlohmann/json.git @ `e6074a6306c7` — license `LICENSE.MIT` (`MIT`, sha256 `9756d15550eb...`)
- `pub-nu-scripts`: https://github.com/nushell/nu_scripts.git @ `11bc9b05eb62` — license `LICENSE` (`MIT`, sha256 `9f5243371c34...`)
- `pub-ocaml-yojson`: https://github.com/ocaml-community/yojson.git @ `5b7820011155` — license `LICENSE.md` (`BSD`, sha256 `d79822a7126e...`)
- `pub-odin-examples`: https://github.com/odin-lang/examples.git @ `494a2699055b` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-okio`: https://github.com/square/okio.git @ `0ad572ba4029` — license `LICENSE.txt` (`Apache-2.0`, sha256 `cfc7749b96f6...`)
- `pub-ollama`: https://github.com/ollama/ollama.git @ `f612236ef149` — license `LICENSE` (`MIT`, sha256 `95fa997c6886...`)
- `pub-onetrueawk`: https://github.com/onetrueawk/awk.git @ `72e9b56caddb` — license `LICENSE` (`unknown`, sha256 `02ad11959492...`)
- `pub-openscad-mcad`: https://github.com/openscad/MCAD.git @ `bd0a7ba3f042` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-openzeppelin`: https://github.com/OpenZeppelin/openzeppelin-contracts.git @ `db61a2b40d61` — license `LICENSE` (`MIT`, sha256 `3f23fb5039b2...`)
- `pub-os-tutorial`: https://github.com/cfenollosa/os-tutorial.git @ `8002382ee56f` — license `LICENSE` (`BSD`, sha256 `982624c48410...`)
- `pub-picorv32`: https://github.com/YosysHQ/picorv32.git @ `ef203c2b0a3f` — license `COPYING` (`ISC`, sha256 `469f6264d9c5...`)
- `pub-pure-bash`: https://github.com/dylanaraps/pure-bash-bible.git @ `8c19d0b482b0` — license `LICENSE.md` (`MIT`, sha256 `4dcc65071284...`)
- `pub-r-cli`: https://github.com/r-lib/cli.git @ `de03c6ce8b34` — license `LICENSE` (`unknown`, sha256 `9e302e4d0ba5...`)
- `pub-racket-json`: https://github.com/racket/racket-pkg-website.git @ `5df03cf1b343` — license `LICENSE.txt` (`LGPL (external test only)`, sha256 `58244e1aebc1...`)
- `pub-racket-srfi1`: https://github.com/scheme-requests-for-implementation/srfi-1.git @ `72442d678961` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-raylib`: https://github.com/raysan5/raylib.git @ `2a87b533f519` — license `LICENSE` (`Zlib`, sha256 `185ae1102a3c...`)
- `pub-ripgrep`: https://github.com/BurntSushi/ripgrep.git @ `496a9db8afad` — license `COPYING` (`MIT`, sha256 `dfe7d0a6134a...`)
- `pub-sinatra`: https://github.com/sinatra/sinatra.git @ `2e3f79139154` — license `LICENSE` (`MIT`, sha256 `a2ae1f02d321...`)
- `pub-sqlfluff`: https://github.com/sqlfluff/sqlfluff.git @ `a3d24f1f2c35` — license `LICENSE.md` (`MIT`, sha256 `22dce2dc3663...`)
- `pub-swift-argparser`: https://github.com/apple/swift-argument-parser.git @ `56a2bc5f22e0` — license `LICENSE.txt` (`Apache-2.0`, sha256 `825e0fb91b4e...`)
- `pub-swipl-http`: https://github.com/SWI-Prolog/packages-http.git @ `d301a7d01314` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-tf-s3`: https://github.com/terraform-aws-modules/terraform-aws-s3-bucket.git @ `65413ddedcd5` — license `LICENSE` (`Apache-2.0`, sha256 `6d1d968fb225...`)
- `pub-typst-templates`: https://github.com/typst/templates.git @ `f9eaec673858` — license `LICENSE` (`MIT`, sha256 `427747d074f8...`)
- `pub-upickle`: https://github.com/com-lihaoyi/upickle.git @ `87e0b24b8c81` — license `LICENSE` (`MIT`, sha256 `9294dcc215e5...`)
- `pub-vlang-vab`: https://github.com/vlang/vab.git @ `fe4c3b4701ae` — license `LICENSE` (`MIT`, sha256 `6cc6f754de64...`)
- `pub-vunit`: https://github.com/VUnit/vunit.git @ `5d6ff35471fc` — license `None` (`none_found_at_root`, sha256 `-...`)
- `pub-wasm-testsuite`: https://github.com/WebAssembly/testsuite.git @ `8e2554a5363c` — license `LICENSE` (`Apache-2.0`, sha256 `2e54cd84a645...`)
- `pub-webgpu-samples`: https://github.com/webgpu/webgpu-samples.git @ `e040ec1a20db` — license `LICENSE.txt` (`BSD`, sha256 `85563f821a63...`)
- `pub-zlib`: https://github.com/madler/zlib.git @ `3a4e51569cbd` — license `LICENSE` (`Zlib`, sha256 `439c75ab12b3...`)
- `pub-zod`: https://github.com/colinhacks/zod.git @ `43ef1883df72` — license `LICENSE` (`MIT`, sha256 `b2c8ff4b6e2a...`)
