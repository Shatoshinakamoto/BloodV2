# Upstream `anomalyco/blood` Selective Sync Ledger (`bloodv2`)

Selective clean-room sync of security, Windows path hygiene, sharding, and IR safety rules into `projects/bloodv2/tools/bv2emit/`.

| Upstream Ref | Area | Implementation | Key Invariant |
|---|---|---|---|
| `#14329` | Windows bare drive-prefix path join safety | `workspace_setup.is_bare_drive_prefix`, `normalize_drive_root`, `safe_join_path`; `shadow_workspace._safe_child` | `C:` / `A:` normalize to `C:\` / `A:\`; relative drive-qualified paths rejected (`CWE-22`) |
| `#14391` | `os.lstat` symlink & junction refusal | `workspace_setup.is_symlink_or_reparse`, `refuse_if_symlink`; enforced during bootstrap, `detect_workspace`, `emit_starter_bundle`, and `_safe_child` component walks | Never follow symlinks/reparse junctions (`CWE-59`) |
| `#14324` | Corpus harness sharding & latency ranking | `run_corpus_wave4_roundtrip.py` `--shard i/N` (`parse_shard_spec`, `select_shard`) and `--slowest K` (`slowest_k`) | Disjoint complete partition across `1/N..N/N`, deterministic top-K slowest reporting |
| `#14309` | Checked `Scalar.range` casts | `bv2_ir_v2.py` (`bv2_range_cast` across all 20 targets + `js`) | Runtime `[min, max]` validation; rejects silent narrowing |
| `#14331` | Finite IEEE-754 float guards | `bv2_ir_v2.py` (`bv2_finite_f64` / IEEE-754 bit checks across all 20 targets + `js`) | Rejects `NaN`/`±Inf` on operands, div-by-zero, and results |
| `#14315` | `wasm32`-safe `u8`/`u16` narrow shift masks | `bv2_ir_v2.py` (`bv2_narrow_shift_u8`, `bv2_narrow_shift_u16`) | Masks shift amount (`& 7` / `& 15`) and result (`& 0xFF` / `& 0xFFFF`) |
| `#14305` | Transparent C wrapper rules | `bv2_ir_v2.py` (`c_wrapper` validator + `extern "C"` / `#[unsafe(no_mangle)] pub extern "C"`) | Enforces `abi="c"`, `transparent=true`, no varargs/heap allocation |
| `#14671` (`8cc3dcf`) | Bare zero-field unit struct values (`struct Empty {}`) | `bv2_ir_v2.py` (all 20 targets + `js`, `_c_unit_struct_defs`, `_cpp_unit_struct_defs`) | Allows `0..32` struct fields with empty `init`; emits dummy `uint8_t _unit;` in C/C++ (and `_unit: u32` in WGSL / `uint _unit;` in GLSL) to avoid empty-struct UB |
| `#14678` (`0059213`) | UTF-8 BOM stripping & corrupt/NUL binary header refusal | `bv2_ir_v2.py` (`parse_bv2_ir_v2_bytes`, `validate_bv2_ir_v2`, `_check_raw_binary_header_and_nul`, `_check_str_header_and_nul`) | Strips single leading `\xef\xbb\xbf` / `\ufeff`; fails closed on NUL bytes, ELF/PE/PNG/PDF/ZIP/gzip/WASM/SQLite/UTF-16/UTF-32 headers, double BOM, invalid UTF-8, and non-finite JSON constants |
| `#14566` (`e4625fd`) | Static enum variant edge pruning | `bv2_ir_v2.py` (`resolve_static_enum_edges` across all 20 targets + `js`) | Skips infeasible switch/match edges when matching on a statically known inline `sample_variant` tag |
| `#14529` (`eee2212`) | Clean trap-latch retirement on inline `wasm32` / `wasm_wat` abort traps | `bv2_ir_v2.py` (`emit_wat_abort_trap`, `wat` target) | Clears `$trap_latch` to `0` immediately before `(unreachable)` followed directly by clean block termination |
| `#14664` (`c6a8054`) | Deterministic content-addressed SHA-256 `blob_id` pack/verify | `bv2_ir_v2.py` (`canonical_ir_v2_bytes`, `pack_bv2_ir_v2_bundle`, `unpack_bv2_ir_v2_bundle`) | Constant-time `hmac.compare_digest` verification of `sha256:<hex>` and canonical byte equality; fails closed on 1-byte payload corruption |
| `#14711` (`7f39995`) | ASCII control-byte path rejection | `workspace_setup.path_has_control_byte`; `safe_join_path`, `check_manifest_rel_path`, `write_atomic` | Rejects `0x00..=0x1f` and `0x7f`; permits `0x20`, `0x7e`, and UTF-8 `>= 0x80` (`CWE-22`) |
| `#14695` (`7e16b73`) | Shared parent-segment (`..`) scanner | `workspace_setup.has_parent_segment_in`, `_next_segment_span`, `_win_root_end`, `check_manifest_rel_path`; `shadow_workspace._safe_child` | POSIX splits `/` only; Windows non-verbatim skips root and scans `/`/`\`; strict verbatim `\\?\` scans `\` only (`CWE-22`) |
| `#14673`/`#14781`/`#14857` | Atomic replace preserving mode + explicit `file_mode` (`0o600`) | `workspace_setup.write_atomic`; `sandbox_tier3_cache_tier5.Tier5CasIndex` | Refuses symlinks/non-regular targets; preserves `st_mode & 0o777` (strips `0o7000`, default `0o644`) or explicit `file_mode` via POSIX `fchmod` before `os.replace` (`CWE-59`) |
| `#14497` (`a9fbf92`) | Manifest lexical path guard & atomic `0o600` cache writes | `workspace_setup.check_manifest_rel_path`, `shadow_workspace._safe_child`, `Tier5CasIndex.{save,put_bytes}` | Rejects rooted/drive/control-byte/`..` manifest paths; writes CAS index/blobs atomically at `0o600` |
| `#13909` (`e3f285e`) | JSON line-sep & unicode C0/DEL escape options | `bv2_ir_v2.encode_json_str_with_options` | Optional `\u2028`/`\u2029`, lowercase `\u00xx` C0 escapes, and `\u007f` DEL escape |
| `#14769` (`ee377f2`) | Reject ASCII DEL (`0x7F`) & C0 controls in IR/parser | `bv2_ir_v2.{_validate_utf8_str,_check_str_header_and_nul}`, `bv2parse.parse_bv2` | Rejects `0x7F` alongside C0 control chars (keeping `\n`/`\r`/`\t` allowed where permitted) |
| `#14783` (`951093e`) | Reject duplicate declarations | `bv2_ir_v2._validate_doc_dict`, `bv2parse.{parse_module,_parse_fn}` | Rejects duplicate enum/constant names in IR v2 and duplicate function/parameter names in `.bv2` parser |
| `#14770` (`79653fa`) | Validate 256-bit `RVal` `lane_bits` width | `bv2_ir_v2.{is_valid_lane_bits,checked_lane_u64,checked_set_lane_u64}` | Power-of-two divisors of 64 (`1,2,4,8,16,32,64`) and `lane * lane_bits < 256` |
| `#14646` (`b38695c`) | Object/DWARF NUL C-string, `SecId`, and Mach-O reloc bounds | `bv2_ir_v2.{check_no_nul_cstr,check_valid_section_id,check_macho_reloc_addr}` | Rejects NUL/invalid UTF-8, out-of-bounds `SecId`, and Mach-O `r_address` bit 31 (`R_SCATTERED`) |
| `#14792` (`3014b34`) | `wasm32`-safe scalar `f16` integer compares & NaN test | `bv2_ir_v2.{f16_bits_is_nan,eval_f16_icmp_cmp,emit_wat_f16_is_nan_i16}` | Pure integer binary16 magnitude/ordered-key lowering avoiding `fcmp half` hangs on Clang 21/22 `wasm32` |

Upstream sync window extended: `c90b6a8875f0 -> 89c3c313f967` (`#14671`, `#14678`, `#14566`, `#14529`, `#14664`), **Wave N6 `89c3c313f967 -> 11193cbb1ecf`** (145 commits inspected: **12 Ported**, **3 Already-solved**, **130 Skipped**), and **Wave N7 `11193cbb1ecf -> c2173f48e1cd`** (14 commits inspected: **0 Ported**, **0 Already-solved**, **14 Skipped**).

## Wave N6 Commit Ledger (`89c3c313f967..11193cbb1ecf`, 145 commits)

Every commit in `anomalyco/blood` `89c3c313f967..11193cbb1ecf` (ordered oldest → newest) is classified below.

| # | Commit | PR | Status | Subject & Concise Technical Reason |
|---:|---|---|---|---|
| 001 | `44ac045` | `#13884` | Skipped | `fix(bgrep): check Unicode Uppercase property in smart case` — `apps/bgrep` search CLI; not in `bv2emit`. |
| 002 | `4a5abbe` | `#14719` | Skipped | `refactor(ingest): split bind.blood into submodules` — compiler-internal module split. |
| 003 | `7f39995` | `#14711` | **Ported** | `refactor(compiler/host): export path_has_control_byte` — added `workspace_setup.path_has_control_byte` (`0x00..=0x1f`, `0x7f`) reused in `safe_join_path`, `check_manifest_rel_path`, `write_atomic`, and `shadow_workspace._safe_child`. |
| 004 | `eda3222` | `#14673` | **Ported** | `fix(std/sys/fs): preserve file mode in write_atomic and durable` — added `workspace_setup.write_atomic` preserving existing regular-file `0o777` mode (stripping `0o7000`, defaulting `0o644`), refusing symlinks/non-regular targets, skipping POSIX `fchmod` on Windows. |
| 005 | `c4d8d17` | `#14709` | Skipped | `refactor(ui/terminal): use UPPER_SNAKE for priv consts` — UI/terminal style refactor. |
| 006 | `afa4b79` | `#13907` | Skipped | `feat(std.url): add QueryParams.parse_lossy` — URL query parser; not in `bv2emit`. |
| 007 | `f66cceb` | `#14676` | Skipped | `fix(bfd): keep smart case on for uppercase regex escapes` — `apps/bfd` finder CLI; not in `bv2emit`. |
| 008 | `b051dfc` | `#14718` | Skipped | `refactor(ui/kit): use canonical arrow callback types` — UI kit refactor. |
| 009 | `04aac83` | `#14655` | Skipped | `refactor(backend/arm64): share frame limit, RSA, jump tables` — native ARM64 backend internal refactor. |
| 010 | `b938ce7` | `#14692` | Skipped | `refactor(check): reuse live type arena in state_refine_range` — Blood typechecker arena optimization. |
| 011 | `f7ef465` | `#14712` | Skipped | `test(rewrite): set 180s timeout on release migration probe` — upstream rewrite test timeout. |
| 012 | `ecfd0e9` | `#14723` | Skipped | `fix(http): strip x-amz-security-token across redirect origins` — HTTP/S3 client; no HTTP/S3 stack in `bv2emit`. |
| 013 | `de61865` | `#14715` | Already-solved | `refactor(drive): share pre-dispatch raw-argv UTF-8 guard` — `bv2_ir_v2.parse_bv2_ir_v2_bytes` already enforces strict UTF-8 decoding; `bv2emit` has no raw-argv rewrite/check-pack CLI. |
| 014 | `e3f285e` | `#13909` | **Ported** | `feat(std.json): add line-sep and unicode escape PutStrOptions` — added `bv2_ir_v2.encode_json_str_with_options` (`escape_line_separators` for `U+2028`/`U+2029`, `escape_controls_unicode` for C0 `\u00xx`, `escape_del` for `\u007f`). |
| 015 | `3a296f2` | `#14687` | Skipped | `fix(config): avoid extra origin/merge copies and fix Value doc` — `pkg/config` TOML loader perf/doc cleanup. |
| 016 | `7e16b73` | `#14695` | **Ported** | `feat(std/path): add has_parent_segment_in on shared scanner` — added `workspace_setup.has_parent_segment_in` (`_next_segment_span` + `_win_root_end`: POSIX `/` only, Windows non-verbatim skips root and checks `/`/`\`, strict verbatim `\\?\` checks `\` only). |
| 017 | `c699452` | `#14732` | Skipped | `fix(bsqlite): check freelist head before tree clear and drop` — `pkg/bsqlite` storage engine; not in `bv2emit`. |
| 018 | `dffd941` | `#14725` | Skipped | `test(bgrep): deduplicate walk tests` — upstream `bgrep` test cleanup. |
| 019 | `7291ae7` | `#14728` | Skipped | `test(bdu): deduplicate sum, scan, and report parity tests` — upstream `bdu` test cleanup. |
| 020 | `7774656` | `#14740` | Skipped | `fix(backend/opt): bound aa_dyn_stride with an iterative loop` — compiler alias-analysis IR pass; `bv2parse` already caps recursion (`MAX_DEPTH = 32`). |
| 021 | `81464b5` | `#14735` | Skipped | `fix(emit): emit DWARF debug info for wasm32 with --symbols` — LLVM/wasm-ld DWARF pipeline; `bv2emit` emits text WAT only. |
| 022 | `452b984` | `#14748` | Skipped | `refactor(http): rename internal DriveResult.None to Stay` — `pkg/http` internal enum rename. |
| 023 | `1ef208b` | `#14744` | Skipped | `refactor(llvm): merge emit_lane_q15_call2 and call3` — LLVM SIMD intrinsic helper dedup. |
| 024 | `bae3874` | `#14730` | Skipped | `perf(std.enc): scan is_lower_hex in SIMD chunks` — SIMD hex scanner in Blood stdlib. |
| 025 | `f3f7397` | `#14654` | Skipped | `refactor(bld): use std maps in seen_libs and shared ELF readers` — `tools/bld` linker helper refactor. |
| 026 | `e7bfaab` | `#14710` | Skipped | `fix(mcp.client): fall back on legacy-only discover result` — MCP client package; not in `bv2emit`. |
| 027 | `ff4442b` | `#14746` | Skipped | `fix(linker/wasm): skip discarded COMDAT debug sections` — native Wasm linker; not in `bv2emit`. |
| 028 | `3ba7753` | `#14706` | Skipped | `feat(ui/web): add renderer backend, wgslUrl, and device opts` — web UI renderer options. |
| 029 | `a3a825d` | `#14750` | Skipped | `refactor(ui.tokens): lift PointerCursor from ui` — UI tokens refactor. |
| 030 | `590eb2a` | `#14762` | Skipped | `refactor(cfg): check op operand bounds via Cfg.each_role` — compiler CFG internal refactor. |
| 031 | `928f824` | `#14705` | Skipped | `fix(check,query): release Shared<Mutex<T>> via release_mutex` — compiler mutex lifetime fix; `bv2emit` is single-threaded. |
| 032 | `60153c6` | `#14738` | Skipped | `fix(ui/ios): route surface notifications through a relay object` — iOS UI lifecycle fix. |
| 033 | `78917d0` | `#14766` | Skipped | `refactor(linker/core): share weak-undef and merge helpers` — native linker refactor. |
| 034 | `03adb11` | `#14736` | Skipped | `feat(tls): add opt-in VerifyPolicy.DangerAcceptInvalidCerts` — `bv2emit` has no TLS client; keep strict deny-by-default cert posture. |
| 035 | `5e83ffd` | `#14739` | Skipped | `perf(store_v2): batch sealed std backing reads in admit_batch` — compiler `store_v2` I/O batching. |
| 036 | `4b6c301` | `#14767` | Skipped | `refactor(backend/fuzz): share i8 check scaffolding and bounds` — upstream backend fuzz harness refactor. |
| 037 | `bda6b95` | `#14763` | Skipped | `test(binfmt): deduplicate symbols, patch, and isa tests` — upstream `binfmt` test cleanup. |
| 038 | `3a4ce05` | `#14764` | Skipped | `test(bfd): deduplicate tracked and output tests` — upstream `bfd` test cleanup. |
| 039 | `9cd4464` | `#14755` | Skipped | `fix(emit): warn once when default object cache is rejected` — compiler host object-cache stderr warning. |
| 040 | `640b683` | `#14696` | Skipped | `feat(xml,epub): add Scanner.from_document for UTF-16 docs` — XML/EPUB UTF-16 input; `bv2_ir_v2` intentionally refuses UTF-16/UTF-32 BOMs per `#14678`. |
| 041 | `c0c85ec` | `#14778` | Already-solved | `refactor(host,dev_arm64): share open_safe_ancestor_dir walk` — `shadow_workspace._safe_child` already walks every intermediate/leaf component calling `workspace_setup.refuse_if_symlink`. |
| 042 | `b08ea47` | `#14745` | Skipped | `fix(check,query): validate refined test parameter bases` — Blood typechecker `SigLoad.Test` refinement graph closure. |
| 043 | `251bd40` | `#14716` | Skipped | `perf(query): trust quiet exact-seal Access roots without reads` — incremental query engine optimization. |
| 044 | `9876455` | `#14721` | Skipped | `refactor(backend/opt): derive PassToggle bits from enum order` — backend optimizer bitmask refactor. |
| 045 | `8121ec9` | `#14782` | Skipped | `feat(terminal): add Event.printable_scalar and Kitty key check` — terminal keyboard protocol. |
| 046 | `a686060` | `#14787` | Skipped | `feat(http): bound SseParser last_id with max_id` — HTTP SSE parser; not in `bv2emit`. |
| 047 | `ee377f2` | `#14769` | **Ported** | `fix(bibtex): reject control bytes in keys and dedup scans` — tightened `bv2_ir_v2._validate_utf8_str`, `_check_str_header_and_nul`, and `bv2parse.parse_bv2` to reject ASCII DEL (`0x7F`) alongside C0 control chars. |
| 048 | `951093e` | `#14783` | **Ported** | `fix(proto): reject duplicate imports and stabilize order` — `bv2_ir_v2._validate_doc_dict` now rejects duplicate enum and constant names; `bv2parse` rejects duplicate function and parameter names. |
| 049 | `79653fa` | `#14770` | **Ported** | `fix(backend/interp): validate RVal lane_bits width` — added `bv2_ir_v2.is_valid_lane_bits`, `checked_lane_u64`, and `checked_set_lane_u64` enforcing power-of-two divisors of 64 (`1..64`) and `lane * lane_bits < 256`. |
| 050 | `16db86b` | `#14668` | Skipped | `refactor(linker/incr): share record offsets and decode helpers` — incremental native linker refactor. |
| 051 | `ce07a88` | `#14727` | Skipped | `fix(bterm): share line sanitizer, poll peers first, clean lint` — terminal app `apps/bterm`. |
| 052 | `25f4e4c` | `#14648` | Skipped | `perf(check): pass expr and mode to scalar_lit directly` — compiler typechecker micro-opt. |
| 053 | `d47d35e` | `#14717` | Skipped | `ci: add scoped companion-tools job for bb and bld tools` — upstream GitHub Actions workflow. |
| 054 | `fdf4b3d` | `#12588` | Skipped | `refactor(bsqlite): collapse Database.open* into Options API` — `pkg/bsqlite` API cleanup. |
| 055 | `d95c02d` | `#14720` | Skipped | `refactor(linker/ar,driver): share guards, ingest, and checks` — native archive linker refactor. |
| 056 | `3014b34` | `#14792` | **Ported** | `fix(llvm,wasm): lower scalar f16 compares as i16` — added `bv2_ir_v2.f16_bits_is_nan`, `eval_f16_icmp_cmp`, and `emit_wat_f16_is_nan_i16` using pure integer binary16 math (avoiding `fcmp half` hangs on Clang 21/22 `wasm32`). |
| 057 | `f7eafd0` | `#14756` | Skipped | `perf(drive): skip eager std.catalog unpack on warm build` — compiler driver startup perf. |
| 058 | `9cbb82a` | `#14791` | Skipped | `test(html): deduplicate parse tests` — upstream `pkg/html` test cleanup. |
| 059 | `1e4df30` | `#14722` | Skipped | `refactor(backend/x64): check sub-rsp slot and reuse push_hex` — native x86-64 codegen refactor. |
| 060 | `f765f97` | `#14797` | Skipped | `fix(sketch): skip cuckoo kicks when full, reuse saturating_mul` — `pkg/sketch` probabilistic data structure. |
| 061 | `25a1ba0` | `#14795` | Skipped | `fix(motion): round taper bound up and land bad wheel spans` — UI animation/scroll physics. |
| 062 | `20d39e8` | `#14526` | Skipped | `ci(release): use checkout blood-dev and run stage-share tests` — upstream release CI workflow. |
| 063 | `9083a07` | `#14784` | Skipped | `fix(drive): scope BLOOD_DEV_STATS bypass to direct dev builds` — upstream compiler driver env flag. |
| 064 | `debc0f7` | `#14790` | Skipped | `perf(store_v2): batch admit_diff BFS levels across trees` — compiler `store_v2` BFS batching. |
| 065 | `95de4c7` | `#14794` | Skipped | `perf(query): pre-admit root inputs on narrow DAG waves` — compiler query scheduler perf. |
| 066 | `eb6172d` | `#14781` | **Ported** | `feat(std/sys/fs): add WriteOptions to write_atomic and durable` — `workspace_setup.write_atomic` accepts explicit `file_mode: int | None` (validating `0..0o777`). |
| 067 | `bd25adb` | `#14747` | Skipped | `refactor(compiler): move tests to owning driver and core dirs` — upstream test file relocation. |
| 068 | `46e15a9` | `#14814` | Skipped | `refactor(linker/core): pass GcMode to merge_sections` — native linker GC refactor. |
| 069 | `803ac5e` | `#14802` | Skipped | `test(check,resolve): add type and resolver property tests` — upstream compiler property tests. |
| 070 | `72f2e20` | `#14834` | Skipped | `refactor(backend/fuzz): thread I8CheckAcc through i8 helpers` — upstream backend fuzz refactor. |
| 071 | `c36ec45` | `#14825` | Skipped | `refactor(bterm): unify built-in theme tables into BT_THEMES` — terminal app theme table cleanup. |
| 072 | `4590b3b` | `#14416` | Skipped | `perf(emit,drive_core): cache plain clang version banner` — compiler clang banner cache. |
| 073 | `a5033e0` | `#14827` | Skipped | `fix(grpc): keep decoded messages before bad feed_data frame` — `pkg/grpc` framing; not in `bv2emit`. |
| 074 | `40f91ec` | `#11929` | Skipped | `feat(gpu): add raw-handle bridge and runtime GPU contracts` — `pkg/gpu` hardware bridge; not in `bv2emit`. |
| 075 | `324b88c` | `#14830` | Skipped | `perf(llvm): hoist Vec CoW guards across float ops and locals` — LLVM codegen CoW hoisting. |
| 076 | `206dcb6` | `#14829` | Skipped | `refactor(check): use std.Worklist for six BFS loops` — compiler typechecker refactor. |
| 077 | `733e9b2` | `#14786` | Skipped | `refactor(cfg,lint): add Cfg.succ_csr and share loop walk` — compiler CFG/lint refactor. |
| 078 | `6d8c266` | `#12509` | Skipped | `fix(audio): keep reverb and delay sends per voice` — `pkg/audio` DSP bugfix. |
| 079 | `b336f04` | `#14823` | Skipped | `fix(prove): match 2D grid bounds against scaled-edge guards` — Blood BIR loop-bounds prover. |
| 080 | `0feaf74` | `#12352` | Skipped | `feat(ffi): default extern and export symbol names` — Blood surface syntax FFI defaulting. |
| 081 | `0754c14` | `#14754` | Skipped | `refactor(vt): reorder encode_key_into and drop 3 helpers` — VT terminal encoder refactor. |
| 082 | `0832b07` | `#14731` | Skipped | `fix(bterm): format IoError paths and clear transport lint` — `apps/bterm` error formatting. |
| 083 | `b47a652` | `#14853` | Skipped | `refactor(pty): drop as_ prefix on WaitHandle accessors` — `pkg/pty` naming cleanup. |
| 084 | `b07af4d` | `#14826` | Skipped | `fix(release): re-exec under env -i before probes and builds` — Linux release shell script; `bv2emit` sandboxes already pass `--clearenv`. |
| 085 | `5dc81f6` | `#14817` | Skipped | `test(vt): deduplicate protocol wiring tests` — upstream VT test cleanup. |
| 086 | `ffc0b01` | `#14820` | Skipped | `test(image): deduplicate probe, resize, and qoi tests` — upstream image test cleanup. |
| 087 | `02a311c` | `#14606` | Skipped | `perf(emit): count depth-2 Tier-2 leaf sites from wrappers` — LLVM inlining heuristic counter. |
| 088 | `16f8dad` | `#14570` | Skipped | `perf(eval): reuse scratch arenas and index plan lookups` — compiler const-eval arena perf. |
| 089 | `bdd04fa` | `#14857` | **Ported** | `fix(test,drive): pass POSIX mode 0600 via WriteOptions on save` — `Tier5CasIndex.save` and `put_bytes` now pass `file_mode=0o600` to `workspace_setup.write_atomic`. |
| 090 | `edfe948` | `#14861` | Skipped | `refactor(std_tests): dedup bytes and derive test helpers` — upstream stdlib test cleanup. |
| 091 | `5b98292` | `#14260` | Skipped | `refactor(compiler): widen target_mask from u8 to u16` — compiler binary cache v63 format; `bv2emit` uses string target tuples. |
| 092 | `305c458` | `#14854` | Skipped | `fix(bdu): attach output path on -o export I/O errors` — `apps/bdu` CLI error message. |
| 093 | `73fbeaa` | `#14852` | Skipped | `test(query): add warm-vs-cold incremental check prop tests` — upstream query engine prop tests. |
| 094 | `7fc2f7b` | `#14690` | Skipped | `fix(lint): scope sleep_in_test pins and allow Clock.Sim` — Blood linter rule scoping. |
| 095 | `4888aa6` | `#14860` | Skipped | `fix(prove): follow loop-local binder slots in idx-len proofs` — Blood BIR loop-bounds prover. |
| 096 | `7516e07` | `#14878` | Skipped | `ci(companion-tools): stage pkg/binfmt in workspace` — upstream CI workflow tweak. |
| 097 | `901d65f` | `#14504` | Skipped | `fix(ldoracle): report Wasm skips and share v14 sidecar offsets` — upstream linker oracle tool. |
| 098 | `1278a4a` | `#14871` | Skipped | `perf(store_v2): shrink STD_FRAME_READAHEAD to 1024 bytes` — compiler `store_v2` buffer tuning. |
| 099 | `c9dab4b` | `#14751` | Skipped | `fix(backend/opt): clear stale TBAA on sibling CSE load entries` — compiler CSE/TBAA optimizer pass. |
| 100 | `03ef786` | `#14849` | Skipped | `perf(own): deduplicate callee change paths in one pass` — Blood ownership checker perf. |
| 101 | `8cc702d` | `#14850` | Skipped | `perf(own): avoid quadratic closure scans in body checks` — Blood ownership checker perf. |
| 102 | `5a30bdc` | `#14585` | Skipped | `fix(backend): gate ELF DebugStr merge and share core helpers` — ELF64 object writer internal refactor. |
| 103 | `184ec1b` | `#14863` | Skipped | `fix(math): avoid spurious NaN in Quat.mul and DQuat.mul` — `pkg/math` quaternion algebra; `bv2_ir_v2` has scalar `f64` only. |
| 104 | `9ab2040` | `#14870` | Skipped | `refactor(grammar): share JSON Schema keyword classifier` — `pkg/grammar` refactor. |
| 105 | `1621574` | `#14877` | Skipped | `fix(image): do not reuse prior GIF disposal for unspecified` — `pkg/image` GIF decoder. |
| 106 | `e87a0ed` | `#14846` | Skipped | `feat(jwt.http): add cached HTTP JWKS fetcher` — HTTP JWT key fetcher; not in `bv2emit`. |
| 107 | `bf4e01d` | `#14555` | Already-solved | `fix(link,query): canonicalize LayoutId in baked const digests` — `bv2_ir_v2.canonical_ir_v2_bytes` and `pack_bv2_ir_v2_bundle` already digest canonical sorted-key JSON with zero store-local IDs. |
| 108 | `b38695c` | `#14646` | **Ported** | `fix(backend/obj): reject NUL names, bad SecId, and wide relocs` — added `bv2_ir_v2.check_no_nul_cstr`, `check_valid_section_id`, and `check_macho_reloc_addr` (rejecting bit 31 `R_SCATTERED`). |
| 109 | `ceb2252` | `#14835` | Skipped | `fix(log): avoid losing log.File lines on worker bursts` — `pkg/log` concurrent queue backpressure. |
| 110 | `e445e25` | `#14859` | Skipped | `perf(query): skip eager pack load on small seeded DAG waves` — compiler query engine perf. |
| 111 | `b4de9f2` | `#14872` | Skipped | `test(vt): deduplicate select, decsca, and dcs tests` — upstream VT test cleanup. |
| 112 | `b56403a` | `#14874` | Skipped | `test(kv): deduplicate model fuzz and stream verify tests` — upstream KV test cleanup. |
| 113 | `a9fbf92` | `#14497` | **Ported** | `fix(bb,driver): frame v3 cache entries and check manifest paths` — added `workspace_setup.check_manifest_rel_path`, wired into `shadow_workspace._safe_child`, and switched `Tier5CasIndex` (`save`/`put_bytes`) to `write_atomic(..., file_mode=0o600)`. |
| 114 | `44eaa1f` | `#14879` | Skipped | `docs(invariants): allow test_deps-only internal packages` — upstream docs policy edit. |
| 115 | `a7d1ba1` | `#14838` | Skipped | `refactor(ui/terminal): add clear_hover and trim 4 helpers` — terminal UI hover refactor. |
| 116 | `7ffbd54` | `#14884` | Skipped | `perf(query): batch Instance and Emit demands in bake_direct_at` — compiler query batching perf. |
| 117 | `c1edac3` | `#14887` | Skipped | `perf(llvm): copy buf_cow_copy handle back with memcpy` — LLVM runtime buffer CoW copy micro-opt. |
| 118 | `fa4ed16` | `#14571` | Skipped | `perf(bsqlite): stream outer index joins for ORDER BY LIMIT` — `pkg/bsqlite` query planner perf. |
| 119 | `4d94da5` | `#14839` | Skipped | `feat(image): add Hermite/Gaussian filters and resample plans` — `pkg/image` resampling filters. |
| 120 | `5eb8a9a` | `#14889` | Skipped | `refactor(linker/ar): use Vec.sort_by and std.bytes.cmp` — native `ar` linker refactor. |
| 121 | `b07d35f` | `#14577` | Skipped | `feat(mermaid): add mindmap parser and layout` — `pkg/mermaid` diagram renderer. |
| 122 | `1ec3768` | `#14777` | Skipped | `refactor(http): drop http.App for Routes and closure serve` — `pkg/http` API cleanup. |
| 123 | `bb5edd9` | `#14893` | Skipped | `fix(query): fall back to ReadAt when ReadView table is full` — compiler query store fallback. |
| 124 | `38ab3b0` | `#14903` | Skipped | `test(release): stage preflight files for sparse-checkout probe` — upstream release test fix. |
| 125 | `1f7a4bd` | `#14650` | Skipped | `feat(std/sim): add std.sim.Clock, Clock.Sim, and Clock.Offset` — Blood deterministic sim clock stdlib. |
| 126 | `cf083e7` | `#14899` | Skipped | `feat(prove): track shrinking and midpoint unsigned loop bounds` — Blood BIR loop-bounds prover. |
| 127 | `463b810` | `#14892` | Skipped | `feat(ui.tokens): add KeyChord.parse and KeyChord.format` — UI keyboard shortcut tokens. |
| 128 | `fdab37d` | `#14883` | Skipped | `fix(std.perf): skip proc_pid_rusage lookup on Apple apps` — macOS/iOS perf counter guard. |
| 129 | `b82cc12` | `#14891` | Skipped | `refactor(drive_core): split link_toolchain probes and hints` — compiler driver file split. |
| 130 | `f81ec4c` | `#14909` | Skipped | `refactor(bterm): split main.blood into single_pane and app/` — `apps/bterm` file split. |
| 131 | `e083381` | `#13503` | Skipped | `fix(cfg,check): forward block failures through inline closures` — Blood closure error-forwarding semantics. |
| 132 | `6b4af57` | `#14911` | Skipped | `refactor(linker/wasm): reuse std and linker.core helpers` — native Wasm linker refactor. |
| 133 | `109a2a5` | `#14862` | Skipped | `fix(ui.app): reopen hidden ClosePolicy.Hide window on EV_REOPEN` — desktop UI window lifecycle fix. |
| 134 | `085583b` | `#14836` | Skipped | `feat(std,terminal): honor FORCE_COLOR and CLICOLOR_FORCE in Env` — terminal ANSI color env detection. |
| 135 | `8ab1de7` | `#14880` | Skipped | `feat(gpu): add compressed texture formats and block RowLayout` — `pkg/gpu` texture format API. |
| 136 | `55046ab` | `#14906` | Skipped | `refactor(eval): split plan.blood into attrs and items` — compiler eval planner file split. |
| 137 | `2ec9129` | `#14898` | Skipped | `perf(query): add 32 MiB soft flush threshold to Writer` — compiler query writer buffer tuning. |
| 138 | `29947d9` | `#14448` | Skipped | `perf(llvm): branch cold on checked-add TRE overflow` — LLVM tail-recursion-elim cold branch. |
| 139 | `6409e1e` | `#14638` | Skipped | `feat(mermaid): add gitGraph parser and layout` — `pkg/mermaid` diagram renderer. |
| 140 | `840e5d2` | `#14881` | Skipped | `feat(lint): emit optional namespace in lint --json` — Blood compiler `lint --json` schema addition. |
| 141 | `0b93160` | `#14902` | Skipped | `test(grpc): deduplicate reactor tests` — upstream `pkg/grpc` test cleanup. |
| 142 | `c601519` | `#14908` | Skipped | `test(bproto): deduplicate export, grpc, and guard tests` — upstream `bproto` test cleanup. |
| 143 | `dbdcf51` | `#14714` | Skipped | `feat(backend): add NVPTX64 PTX backend and bb target wiring` — large GPU backend; `bv2_ir_v2.TARGETS` stays locked to the 20 canonical `bv2emit.LANGS`. |
| 144 | `ceeee0d` | `#14888` | Skipped | `fix(xml): return Truncated at exact token cap EOF in decl open` — `pkg/xml` streaming parser; not in `bv2emit`. |
| 145 | `11193cb` | `#14897` | Skipped | `fix(md): fix NUL flanking, autolink underscore, and task HTML` — `pkg/md` CommonMark/GFM renderer; not in `bv2emit`. |

## Wave N7 Commit Ledger (`11193cbb1ecf..c2173f48e1cd`, 14 commits)

Every commit in `anomalyco/blood` `11193cbb1ecf329e4c3cfb259618ed3c4a784b20..c2173f48e1cdabf6508a928214dd072fcaa9b00d` (ordered oldest → newest) is classified below. No `.py` files in `tools/bv2emit/` were modified in Wave N7 (zero applicable emitter/IR/parser/security/Windows fixes; anti-bloat rule respected).

| # | Commit | PR | Status | Subject & Concise Technical Reason |
|---:|---|---|---|---|
| 001 | `a8d8948` | `#14919` | Skipped | `fix(query): fall back to eager hint read when ReadView is full` — `compiler/query` `std.rt.read_map_register_view` fallback on POSIX `ReadView` slot exhaustion; `bv2emit` has no `ReadView` mmap slot table. |
| 002 | `9c9ea7b` | `#14920` | Skipped | `refactor(linker/macho): reuse std.bytes.cmp and Vec.sort_by` — native Mach-O linker internal refactor; not in `bv2emit`. |
| 003 | `699523e` | `#14824` | Skipped | `docs(terminal): expand README with API, host loop, and env vars` — docs-only edit to `pkg/terminal/README.md`; not in `bv2emit`. |
| 004 | `667bf2d` | `#14407` | Skipped | `fix(ui/linux): frame Wayland scroll axes, v120, and X11 6/7` — `pkg/ui/linux` Wayland/X11 scroll-axis framing, `wl_seat` v8 `axis_value120`, and terminal-phase inbox latch; not in `bv2emit`. |
| 005 | `1aab51b` | `#14882` | Skipped | `fix(bdev/ci): credit namespace changes in lint ratchet-diff` — `apps/bdev/ci/ratchet_diff.blood` namespace-rename diff crediting consuming `blood lint --json`; not in `bv2emit`. |
| 006 | `cd919fe` | `#14885` | Skipped | `perf(drive): mmap memo-verified std.sources on warm builds` — `compiler/drive` + `std/bind` sealed-sysroot `mmap`/`ReadView` memo reuse and `u64`-overflow-clamped `bind.reader_for_len`; `bv2emit` uses arbitrary-precision Python ints, has no `ReadView`/memo sysroot cache, and `slsa_provenance_v1.py` already enforces `O_NOFOLLOW`, `os.fstat`, `_same_file_identity`, and bounded chunk reads (a `0o222` writable-bit refusal would break normal workspace files). |
| 007 | `3f78514` | `#14928` | Skipped | `refactor(linker/core,elf): reuse std.bytes and Vec.sort_by` — `linker/core` ICF and `linker/elf` section-classification internal refactor; not in `bv2emit`. |
| 008 | `d27e776` | `#14935` | Skipped | `refactor(query): drop redundant dag_pair guard and test helper` — `compiler/query` DAG frontier cleanup and test helper dedup; not in `bv2emit`. |
| 009 | `a9175ac` | `#14922` | Skipped | `refactor(eval): move test-only helpers to fixtures_tests` — `compiler/eval` test-only helper relocation; not in `bv2emit`. |
| 010 | `ae1815b` | `#14543` | Skipped | `feat(ui.desktop): add Windows CredentialHost.Live backend` — `pkg/ui/desktop` Win32 Credential Manager (`advapi32` `CredReadW`/`CredWriteW`/`CredDeleteW`) backend; `bv2emit` has no credential or keychain store. |
| 011 | `cecd1a3` | `#14929` | Skipped | `refactor(linker/wasm): mark internal abi items priv` — visibility narrowing (`pub` -> `priv`) in `linker/wasm/abi.blood`; `bv2emit` emits text WAT only. |
| 012 | `079c077` | `#14916` | Skipped | `feat(http.server): use SocketAddr in Config and BoundAddr` — `pkg/http/server` IPv6/dual-stack `SocketAddr` and `v6_only`; `bv2emit` has no HTTP server. |
| 013 | `7677ba0` | `#14896` | Skipped | `perf(check): borrow Target signatures via TargetSig handle` — `compiler/check` `TargetSig` handle borrowing optimization to cut `blood.Sig` clones; not in `bv2emit`. |
| 014 | `c2173f4` | `#14936` | Skipped | `feat(prove): preserve inductive unsigned loop upper bounds` — `compiler/prove/domain/loops/upper.blood` BIR inductive loop-bounds prover; `bv2emit` enforces explicit fuel bounds (`MAX_FUEL = 1_000_000`) and has no BIR prover (consistent with Wave N6 `#14823`/`#14860`/`#14899`). |

## New Modules

- **`tools/bv2emit/bv2_ir_v2.py` (`NXH-OSS-03`):** Rich IR v2 supporting `struct` records (including 0-field unit structs), tagged `enum` variants (with static edge pruning), fuel-bounded `while`/`for` loops (`<= 1_000_000`), checked `Scalar.range` casts, finite IEEE-754 float ops, `wasm32`-safe `u8`/`u16` narrow shifts, UTF-8 string constants, transparent C wrappers, content-addressed bundle pack/verify, and `@generated sha256:<hex>` stamps (`adapter_stamp.py` / `BV2-ENT-19`), transpiling to all **20 canonical `BV2-IR` targets** (`rust`, `rust_nostd`, `c`, `c_freestanding`, `cpp`, `go`, `ts`, `python`, `java`, `csharp`, `zig`, `wgsl`, `sql`, `powershell`, `wat`, `glsl`, `llvm_ir`, `sh`, `awk`, `x86_64_asm`) plus `js` legacy alias. (Coexists alongside legacy `bv2ir_v2.py`.)
- **`tools/bv2emit/bv2_gui_wizard.py` (`NXH-CON-08`):** `<1s` read-only JSON GUI wizard descriptor returning `detected_stacks`, `license_posture` (with GPL/AGPL copyleft boundary flag), `tier0_commands`, `CCR-3` pickers, and `verification_handoff` carrying the honest `"sandbox_verified_only"` badge.

## Verification Command

```powershell
Set-Location projects/bloodv2
python -m unittest tools/bv2emit/test_bv2_ir_v2_all20_and_89c3c31.py tools/bv2emit/test_bv2_ir_v2_and_wizard.py tools/bv2emit/test_upstream_11193cb_sync.py
python -m unittest discover -s tools/bv2emit -p "test_*.py"
python -m unittest discover -s tools/bv2emit -p "test_*.py"
```
