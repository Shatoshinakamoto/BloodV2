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
| `#14912` (`012adf0`) | Duplicate JSON object key refusal | `bv2_ir_v2._reject_duplicate_json_keys` (`parse_bv2_ir_v2_bytes`, `unpack_bv2_ir_v2_bundle`), `slsa_provenance_v1._reject_duplicate_json_keys` (`_parse_json_bounded`) | Fails closed on duplicate keys instead of silent last-key-wins JSON smuggling |
| `#15002` (`a600967`) | Mach-O 16-byte section/segment name bounds | `bv2_ir_v2.{MACHO_NAME16_MAX,check_macho_name16}` | Rejects NUL bytes, invalid UTF-8, and names >16 UTF-8 bytes (extending `#14646`) |
| `#14867`/`#14978` (`8969238`/`ac92507`) | Windows reserved DOS devices, trailing dots/spaces, and NTFS streams | `workspace_setup.{is_win_reserved_device_name,_check_windows_rel_segments}` (`check_manifest_rel_path`, `safe_join_path`) | Rejects `CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9` (with extensions like `nul.blood`), trailing `.`/` `, and `:` ADS streams (`CWE-22`) |
| `#15047` (`62c5a38`) | Case-folded and aliased export path collision refusal | `shadow_workspace.{host_path_case_folds,check_export_collisions}` (`build_and_export`) | Fails closed before writes on ASCII case-folded `exports/` or flat `generated/` basename collisions |
| `#15252` (`286d010`) | Duplicate named types & cumulative constant initializer cap | `bv2_ir_v2.{MAX_CONST_INIT_BYTES,_validate_doc_dict}`; `bv2ir_v2.validate_ir_v2` | Caps cumulative constant initializer bytes at `MAX_IR_BYTES` (1 MiB) on direct-dict validation; rejects duplicate struct/field/function declarations in `bv2ir_v2` |

Upstream sync window extended: `c90b6a8875f0 -> 89c3c313f967` (`#14671`, `#14678`, `#14566`, `#14529`, `#14664`), **Wave N6 `89c3c313f967 -> 11193cbb1ecf`** (145 commits inspected: **12 Ported**, **3 Already-solved**, **130 Skipped**), **Wave N7 `11193cbb1ecf -> c2173f48e1cd`** (14 commits inspected: **0 Ported**, **0 Already-solved**, **14 Skipped**), **Wave N8 `c2173f48e1cd -> 01e26e9597d0`** (202 commits inspected through `3f57c01cc848` at `#201` and live `refs/heads/dev` HEAD `01e26e9597d0` at `#202`: **5 Ported**, **3 Already-solved**, **194 Skipped**), and **Wave N9 `01e26e9597d0 -> c69647847651`** (9 commits inspected: **1 Ported**, **0 Already-solved**, **8 Skipped**).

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

## Wave N8 Commit Ledger (`c2173f48e1cd..01e26e9597d0`, 202 commits)

Every commit in `anomalyco/blood` `c2173f48e1cdabf6508a928214dd072fcaa9b00d..01e26e9597d0fa5f31b799b563dcc3cc8ca858d2` (including `3f57c01cc848` at `#201` and live `refs/heads/dev` HEAD `01e26e9597d0` at `#202`, ordered oldest → newest) is classified below: **5 Ported**, **3 Already-solved**, **194 Skipped**.

| # | Commit | PR | Status | Subject & Concise Technical Reason |
|---:|---|---|---|---|
| 001 | `9ed0c9c` | `#14934` | Skipped | `fix(llvm): pass TreMode.Accum in inline_line_tests` — upstream compiler/backend/linker/tooling change (`llvm`); not in `bv2emit`. |
| 002 | `9b9c29b` | `#14904` | Skipped | `perf(llvm): lower AVX2 u32x8/u64x4 compress/expand via vpermd` — upstream runtime/compiler perf optimization (`llvm`); not in `bv2emit`. |
| 003 | `b69cf64` | `#14749` | Skipped | `fix(bld): revalidate thin-archive and aux sysroot stamps` — `tools/bld` thin-archive and `--sysroot` `.AuxFile` stamp revalidation; native linker not in `bv2emit`. |
| 004 | `6f29bf6` | `#14931` | Skipped | `fix(vt): answer CSI ? 6 n (DECXCPR) with cursor position` — upstream UI/terminal change (`vt`); not in `bv2emit`. |
| 005 | `134ba52` | `#14613` | Skipped | `fix(rt,sys): pin Linux image before signal TLS key creation` — upstream compiler/backend/linker/tooling change (`rt,sys`); not in `bv2emit`. |
| 006 | `4ef49c2` | `#14950` | Skipped | `docs(skill): tighten SKILL.md prose for byte-budget headroom` — docs-only upstream edit (`skill`); not in `bv2emit`. |
| 007 | `5163a9b` | `#14771` | Skipped | `fix(bbtool): tighten bench stats, pstat fallback, and modes` — `tools/bbtool` bench stats, `pstat` fallback, and CLI modes; not in `bv2emit`. |
| 008 | `400c095` | `#14702` | Skipped | `refactor(tui): seal tui.engine and promote tui.NodeKind` — upstream internal refactor (`tui`); not in `bv2emit`. |
| 009 | `66a9ad1` | `#14943` | Skipped | `test(mermaid): deduplicate route and state tests` — upstream test suite edit (`mermaid`); not in `bv2emit`. |
| 010 | `dd3e20a` | `#14945` | Skipped | `test(grpc): deduplicate transport and guard tests` — upstream test suite edit (`grpc`); not in `bv2emit`. |
| 011 | `192ead9` | `#14930` | Skipped | `perf(brotli): speed up encoder match finding` — upstream runtime/compiler perf optimization (`brotli`); not in `bv2emit`. |
| 012 | `807a87f` | `#14932` | Skipped | `perf(std/sync): inline Shared.with across shards` — upstream runtime/compiler perf optimization (`std/sync`); not in `bv2emit`. |
| 013 | `a411894` | `#14949` | Skipped | `refactor(drive_core): split paths.blood into paths/ modules` — upstream internal refactor (`drive_core`); not in `bv2emit`. |
| 014 | `532a5cc` | `#14921` | Skipped | `fix(linker/elf,ldoracle): tighten RELR and oracle checks` — `linker/elf` `DT_RELR*` and `tools/ldoracle` checks; native linker/oracle not in `bv2emit`. |
| 015 | `89b8e78` | `#14941` | Skipped | `fix(std.sys): add handle-relative dir fallback to win_fstatat` — Win32 `NtQueryDirectoryFile` handle-relative `win_fstatat` fallback; `bv2emit` uses Python stdlib `os.lstat`/`os.scandir`. |
| 016 | `a2a7f38` | `#14939` | Skipped | `feat(drive_core): emit SHA-1 build ID on release ELF images` — upstream compiler/backend/linker/tooling change (`drive_core`); not in `bv2emit`. |
| 017 | `a579671` | `#14953` | Skipped | `refactor(linker/incr): reuse std.bytes.cmp, sort_by, and seal 3` — upstream internal refactor (`linker/incr`); not in `bv2emit`. |
| 018 | `7bc3ee1` | `#14926` | Skipped | `perf(terminal): use heap buffers for grid pool compaction` — upstream runtime/compiler perf optimization (`terminal`); not in `bv2emit`. |
| 019 | `da8c333` | `#14955` | Skipped | `docs(ui.desktop,terminal): clarify cred link and terminal docs` — docs-only upstream edit (`ui.desktop,terminal`); not in `bv2emit`. |
| 020 | `1bbbed4` | `#14962` | Skipped | `refactor(query): split EbrMap and DagBag into ebr.blood` — upstream internal refactor (`query`); not in `bv2emit`. |
| 021 | `8c240de` | `#14856` | Skipped | `refactor(compiler): split blood.drive and internal test pkg` — upstream internal refactor (`compiler`); not in `bv2emit`. |
| 022 | `bf11738` | `#14965` | Skipped | `refactor(backend/driver): reuse std.bytes helpers` — upstream internal refactor (`backend/driver`); not in `bv2emit`. |
| 023 | `f8c6f9a` | `#14780` | Skipped | `fix(backend/ll): tighten inline asm constraints and barriers` — `backend/ll/import` inline-asm constraint/clobber parser; `bv2emit` does not import LLVM IR. |
| 024 | `19d6264` | `#14969` | Skipped | `test(backend/arm64,x64): reuse std.bytes helpers` — upstream test suite edit (`backend/arm64,x64`); not in `bv2emit`. |
| 025 | `012adf0` | `#14912` | **Ported** | `feat(ipc): add pure local IPC protocol and framing core` — ported duplicate JSON object key rejection (`_reject_duplicate_json_keys`) into `bv2_ir_v2.{parse_bv2_ir_v2_bytes,unpack_bv2_ir_v2_bundle}` and `slsa_provenance_v1._parse_json_bounded`; local IPC framing not in `bv2emit`. |
| 026 | `f6789c0` | `#14788` | Skipped | `feat(ui/web): add mount() and class-scoped host styles` — upstream UI/terminal change (`ui/web`); not in `bv2emit`. |
| 027 | `12fa93d` | `#14961` | Skipped | `refactor(linker/macho): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `linker/macho`; not in `bv2emit`. |
| 028 | `0d1d452` | `#14966` | Skipped | `refactor(linker/elf): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `linker/elf`; not in `bv2emit`. |
| 029 | `6a2f970` | `#14981` | Skipped | `fix(build): warn when explicit ELF LTO lacks ld.lld` — upstream compiler/backend/linker/tooling change (`build`); not in `bv2emit`. |
| 030 | `005d0ff` | `#14954` | Skipped | `perf(query): demote installed body facets after pack pinning` — upstream runtime/compiler perf optimization (`query`); not in `bv2emit`. |
| 031 | `1f709b1` | `#14948` | Skipped | `fix(bsqlite): drain main on shared WAL FULL and tighten guards` — `pkg/bsqlite` shared-WAL `FULL` checkpoint and lock guards; not in `bv2emit`. |
| 032 | `0c53c27` | `#14982` | Skipped | `test(prove): pin zero-limit pre-latch clamp directly` — upstream test suite edit (`prove`); not in `bv2emit`. |
| 033 | `b5ceaf6` | `#14923` | Skipped | `perf(store_v2): batch prepare_admit_at and lazy prefix reads` — upstream runtime/compiler perf optimization (`store_v2`); not in `bv2emit`. |
| 034 | `f5cfe69` | `#14963` | Skipped | `feat(http): add flat Policy and Answered request guards` — `pkg/http` `Policy` and `Answered` request guards; `bv2emit` has no HTTP server. |
| 035 | `a6174bb` | `#14970` | Skipped | `refactor(backend/arm64): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `backend/arm64`; not in `bv2emit`. |
| 036 | `da812dd` | `#14972` | Skipped | `refactor(backend/x64): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `backend/x64`; not in `bv2emit`. |
| 037 | `a486514` | `#14989` | Skipped | `refactor(query): mark directory, memo, and frontier types priv` — Blood visibility narrowing (`pub` -> `priv`) in `query`; not in `bv2emit`. |
| 038 | `a7df72d` | `#14979` | Skipped | `refactor(backend/codegen): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `backend/codegen`; not in `bv2emit`. |
| 039 | `172bb39` | `#14984` | Skipped | `docs(terminal): tighten pool slab comments and README notes` — docs-only upstream edit (`terminal`); not in `bv2emit`. |
| 040 | `b341b2a` | `#14938` | Skipped | `refactor(backend/opt): merge PGO records in sorted batches` — upstream internal refactor (`backend/opt`); not in `bv2emit`. |
| 041 | `769a67f` | `#14956` | Skipped | `perf(query): stop embedding full Sigs in InstCallbackEntry` — upstream runtime/compiler perf optimization (`query`); not in `bv2emit`. |
| 042 | `8969238` | `#14867` | **Ported** | `fix(workspace): prefer System32 tar.exe on Windows` — ported Windows path hardening (`is_win_reserved_device_name` and `_check_windows_rel_segments`: reserved DOS devices, trailing dots/spaces, NTFS `:` streams) into `workspace_setup.{check_manifest_rel_path,safe_join_path}`; `tar.exe` lookup not in `bv2emit`. |
| 043 | `e6c60af` | `#14917` | Skipped | `feat(gpu): add runtime controls, pipeline cache, and interop` — upstream std/pkg library (`gpu`); not in `bv2emit`. |
| 044 | `671c4bd` | `#14918` | Skipped | `fix(rewrite): admit stubs before placing and quiet --to skips` — upstream compiler/backend/linker/tooling change (`rewrite`); not in `bv2emit`. |
| 045 | `73c22fc` | `#14996` | Skipped | `refactor(bir): split ids_derive into classify and steps` — upstream internal refactor (`bir`); not in `bv2emit`. |
| 046 | `ee49ee9` | `#14988` | Skipped | `refactor(linker/core): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `linker/core`; not in `bv2emit`. |
| 047 | `49bebb9` | `#14810` | Already-solved | `refactor(backend/ll,bb): key import name maps with SipKey` — Python dicts already use randomized SipHash-1-3 (`PYTHONHASHSEED`) in CPython; `bv2emit` has no custom unseeded hash maps. |
| 048 | `6aa98f2` | `#14933` | Skipped | `fix(syntax): keep keyword tone off contextual Blood names` — upstream compiler/backend/linker/tooling change (`syntax`); not in `bv2emit`. |
| 049 | `459200d` | `#14441` | Skipped | `fix(lint): probe scoped .blood targets on Windows` — `blood lint` scoped `file:sym` selector config probing on Windows; `bv2emit` has no scoped selector CLI. |
| 050 | `40cfcba` | `#14951` | Skipped | `perf(regex): skip failed leading X* runs in PCRE search` — upstream runtime/compiler perf optimization (`regex`); not in `bv2emit`. |
| 051 | `ac92507` | `#14978` | **Ported** | `test(drive): avoid reserved nul.blood fixture name` — enforced alongside `#14867` in `workspace_setup.is_win_reserved_device_name` / `_check_windows_rel_segments`, rejecting `nul.blood` and other reserved DOS device names with extensions. |
| 052 | `a7668ae` | `#14977` | Skipped | `test(terminal): deduplicate host io, torture, and input tests` — upstream test suite edit (`terminal`); not in `bv2emit`. |
| 053 | `3912b29` | `#14975` | Skipped | `test(grpc): deduplicate call guard and uring tests` — upstream test suite edit (`grpc`); not in `bv2emit`. |
| 054 | `9b07d7b` | `#15000` | Skipped | `refactor(bsqlite): share disjunctive gate and tighten tests` — upstream internal refactor (`bsqlite`); not in `bv2emit`. |
| 055 | `657d6c2` | `#14976` | Skipped | `feat(simd): widen simd_alignr to u32 and u64 vectors` — upstream std/pkg library (`simd`); not in `bv2emit`. |
| 056 | `6dac2ea` | `#14971` | Skipped | `fix(ui/linux): replace trailing EV_MOVE on full inbox ring` — upstream UI/terminal change (`ui/linux`); not in `bv2emit`. |
| 057 | `8565a51` | `#14864` | Skipped | `perf(emit): bound @inline(always) chains by expanded work` — upstream runtime/compiler perf optimization (`emit`); not in `bv2emit`. |
| 058 | `d5d3191` | `#14925` | Skipped | `perf(bsqlite): default file writers to .Trusted admission` — upstream runtime/compiler perf optimization (`bsqlite`); not in `bv2emit`. |
| 059 | `ccf3681` | `#14796` | Skipped | `fix(ui/ios): confirm input routes only after present succeeds` — upstream UI/terminal change (`ui/ios`); not in `bv2emit`. |
| 060 | `c2dcb37` | `#14986` | Skipped | `refactor(lint): split borrow_arg into intervening and spill` — upstream internal refactor (`lint`); not in `bv2emit`. |
| 061 | `388f2de` | `#15038` | Skipped | `docs(skill,guide): add perf pointer and update perf guide` — docs-only upstream edit (`skill,guide`); not in `bv2emit`. |
| 062 | `c083b22` | `#15040` | Skipped | `refactor(bsqlite): reuse cli.report and test --completions` — upstream internal refactor (`bsqlite`); not in `bv2emit`. |
| 063 | `95b1925` | `#14964` | Skipped | `perf(check): reuse blocker scratch and cache generic shapes` — upstream runtime/compiler perf optimization (`check`); not in `bv2emit`. |
| 064 | `8eeba98` | `#15037` | Skipped | `test(tui): split paint_tests.blood into five topic files` — upstream test suite edit (`tui`); not in `bv2emit`. |
| 065 | `d5c5bbd` | `#15024` | Skipped | `fix(ui/window): track image invalidation stamps to 1024 slots` — upstream UI/terminal change (`ui/window`); not in `bv2emit`. |
| 066 | `1cfd1fc` | `#14775` | Skipped | `fix(profile): separate source page recovery from emit ir_ns` — upstream compiler/backend/linker/tooling change (`profile`); not in `bv2emit`. |
| 067 | `3e9a4a0` | `#14967` | Skipped | `perf(drive): buffer staged refs delta in CheckoutState` — upstream runtime/compiler perf optimization (`drive`); not in `bv2emit`. |
| 068 | `f9215fe` | `#14958` | Skipped | `fix(bawk2): isolate internal globals and return -1 on getline` — `apps/bawk2` internal global `#` prefix and `getline` `IoError`; `bv2_ir_v2` AWK has no `getline` or user `-v` globals. |
| 069 | `03e901f` | `#15026` | Already-solved | `fix(std): skip ENAMETOOLONG child dirs in fs_ops.walk_dir` — `workspace_setup.detect_workspace` already catches `OSError` (including `ENAMETOOLONG`) per-directory and per-entry around `os.scandir`, `is_symlink_or_reparse`, and `is_dir`. |
| 070 | `98fe65e` | `#15036` | Skipped | `test(tar): deduplicate tar tests` — upstream test suite edit (`tar`); not in `bv2emit`. |
| 071 | `a42be3f` | `#15039` | Skipped | `test(grpc): deduplicate server tests` — upstream test suite edit (`grpc`); not in `bv2emit`. |
| 072 | `18cd825` | `#15051` | Skipped | `fix(bsqlite): match BSQLITE_OPEN_FULL_ADMISSION macro spelling` — upstream database package (`bsqlite`); not in `bv2emit`. |
| 073 | `1e5344f` | `#15044` | Skipped | `fix(pdf): preserve AcroForm when writing all pages` — upstream std/pkg library (`pdf`); not in `bv2emit`. |
| 074 | `82cc5fd` | `#15053` | Skipped | `refactor(store_v2): split disk/publish into flat modules` — upstream internal refactor (`store_v2`); not in `bv2emit`. |
| 075 | `01831e4` | `#15057` | Skipped | `test(tools/bld): cover response file and CLI parse helpers` — upstream test suite edit (`tools/bld`); not in `bv2emit`. |
| 076 | `61a8a86` | `#15073` | Skipped | `refactor(eval): split value snapshot and lock-hint helpers` — upstream internal refactor (`eval`); not in `bv2emit`. |
| 077 | `291371c` | `#15019` | Skipped | `fix(bbtool): guard full-span u64 range and fix elapsed rounding` — `tools/bbtool` `u64` full-span RNG and `bls_elapsed_1f` rounding; not in `bv2emit`. |
| 078 | `af30b2b` | `#15079` | Skipped | `test(bsqlite): cover committed histogram COW on Same and Delta` — upstream test suite edit (`bsqlite`); not in `bv2emit`. |
| 079 | `7b21784` | `#15064` | Skipped | `refactor(ui/window): reuse TextRun.size_pt in run_anchor` — upstream internal refactor (`ui/window`); not in `bv2emit`. |
| 080 | `1a1ffbb` | `#15065` | Skipped | `test(tui): split layout_tests.blood into three topic files` — upstream test suite edit (`tui`); not in `bv2emit`. |
| 081 | `40742a1` | `#15083` | Skipped | `refactor(eval): move test-only plan helpers to fixtures_tests` — upstream internal refactor (`eval`); not in `bv2emit`. |
| 082 | `f12ed9f` | `#15066` | Skipped | `fix(md): fix link targets, task newlines, and ANSI autolinks` — upstream std/pkg library (`md`); not in `bv2emit`. |
| 083 | `d395b4a` | `#15067` | Skipped | `fix(mcp/http): do not extend session TTL on 400 responses` — upstream net/crypto/protocol package (`mcp/http`); not in `bv2emit`. |
| 084 | `493b091` | `#15095` | Skipped | `test(bdev): split expires literal in kaizen fixture` — upstream test suite edit (`bdev`); not in `bv2emit`. |
| 085 | `e560071` | `#15058` | Skipped | `test(tools/ldoracle): reuse lc_str and uleb128 helpers` — upstream test suite edit (`tools/ldoracle`); not in `bv2emit`. |
| 086 | `2235a16` | `#15021` | Skipped | `release: prepare v2027.1.1` — upstream release version bump; not in `bv2emit`. |
| 087 | `de88548` | `#15090` | Skipped | `test(tui): fold r10_tests and r11_tests into topic test files` — upstream test suite edit (`tui`); not in `bv2emit`. |
| 088 | `9b0632f` | `#15091` | Skipped | `test(terminal): split r7_tests.blood into topic test files` — upstream test suite edit (`terminal`); not in `bv2emit`. |
| 089 | `a9c762b` | `#15097` | Already-solved | `fix(sys/fs): avoid 1-byte probe on zero-size bounded reads` — `slsa_provenance_v1.{read_file_bounded_sha256,read_json_safe}` already read `READ_CHUNK_BYTES` directly at offset 0 without a 1-byte probe on zero-stat files. |
| 090 | `707cd8b` | `#15009` | Skipped | `fix(ui/web): use cross-realm Node.prototype brand checks` — upstream UI/terminal change (`ui/web`); not in `bv2emit`. |
| 091 | `655b76e` | `#15085` | Skipped | `test(graph): deduplicate bellman_ford, exact, and csr tests` — upstream test suite edit (`graph`); not in `bv2emit`. |
| 092 | `4a4ec20` | `#15099` | Skipped | `fix(bawk2): stop treating NO_MATCH_CP as a bracket range end` — `apps/bawk2` regex `NO_MATCH_CP` bracket range guard; `bv2emit` has no ERE regex compiler. |
| 093 | `dabec6a` | `#15025` | Skipped | `fix(ui): default headless render to one frame` — upstream UI/terminal change (`ui`); not in `bv2emit`. |
| 094 | `9b37454` | `#15116` | Skipped | `test(tui): dedup r10/r11 test helpers and move test_col_scroll` — upstream test suite edit (`tui`); not in `bv2emit`. |
| 095 | `b426a4b` | `#15111` | Skipped | `fix(terminal): match truecolor TERM names and ignore empty STY` — upstream UI/terminal change (`terminal`); not in `bv2emit`. |
| 096 | `d41d826` | `#15102` | Skipped | `test(diff): deduplicate merge3 and ffi tests` — upstream test suite edit (`diff`); not in `bv2emit`. |
| 097 | `82dca81` | `#15120` | Skipped | `test(terminal): dedup r7 test helpers and tidy framing headers` — upstream test suite edit (`terminal`); not in `bv2emit`. |
| 098 | `dfb640f` | `#15121` | Skipped | `test(tools/bld): refresh out_st2 before reclaimable base checks` — upstream test suite edit (`tools/bld`); not in `bv2emit`. |
| 099 | `f424a26` | `#15114` | Skipped | `refactor(query): split snapshot_io codec helpers into codec` — upstream internal refactor (`query`); not in `bv2emit`. |
| 100 | `09966b2` | `#15123` | Skipped | `refactor(eval): split BufSim planning out of value/write` — upstream internal refactor (`eval`); not in `bv2emit`. |
| 101 | `a99fb80` | `#15139` | Skipped | `feat(crypto): add x25519, ecdh, chacha20, hkdf, scrypt, hmac-sha1, digests, and ct_eq` — `pkg/crypto` aws-lc bindings (22 ops); `bv2emit` uses Python stdlib `hashlib.sha256` and `hmac.compare_digest` only. |
| 102 | `eed1538` | `#15130` | Skipped | `test(ui/routing): split input_handler_tests.blood into 5 files` — upstream test suite edit (`ui/routing`); not in `bv2emit`. |
| 103 | `b7e8144` | `#15145` | Skipped | `feat(tls): add VerifyPolicy.PinLeafSha256 fingerprint pinning` — upstream net/crypto/protocol package (`tls`); not in `bv2emit`. |
| 104 | `83877da` | `#15146` | Skipped | `feat(crypto): migrate auth/signing pkg callers and tighten crypto_guard` — `pkg/*` crypto migration and `bdev kaizen` `crypto_guard`; `bv2emit` has no custom crypto or TLS callers. |
| 105 | `da9da39` | `#15140` | Skipped | `refactor(eval): split buffer fill and copy helpers from buf` — upstream internal refactor (`eval`); not in `bv2emit`. |
| 106 | `ff63008` | `#15150` | Skipped | `feat(dtls): add sans-i/o dtls 1.2 service and aws-lc backend` — upstream net/crypto/protocol package (`dtls`); not in `bv2emit`. |
| 107 | `8b356fd` | `#15022` | Skipped | `perf(std/math): check is_nan with unordered x != x` — `std.f32/f64.is_nan` `x != x` lowering; `bv2_ir_v2` emits native `isfinite`/`IsNaN`/AWK `x == x` and keeps integer `f16` bit tests for `wasm32` (`#14792`). |
| 108 | `5ac55a7` | `#15152` | Skipped | `docs(skill): list dtls in SKILL.md package index` — docs-only upstream edit (`skill`); not in `bv2emit`. |
| 109 | `0a9b9ca` | `#15054` | Skipped | `feat(bdev): discover backend and linker bootstrap manifests` — upstream compiler/backend/linker/tooling change (`bdev`); not in `bv2emit`. |
| 110 | `a600967` | `#15002` | **Ported** | `fix(backend/obj): reject overlong or NUL Mach-O 16-byte names` — added `bv2_ir_v2.MACHO_NAME16_MAX = 16` and `check_macho_name16` rejecting NUL, invalid UTF-8, and >16 UTF-8 byte Mach-O section/segment names (extending `#14646`). |
| 111 | `dc48e43` | `#15015` | Skipped | `fix(linker/driver): share limit bounds and weak-undef check` — `linker/driver` `limits_in_bounds` and `is_strong_sym_ref`; native linker not in `bv2emit`. |
| 112 | `cb8f80e` | `#15017` | Skipped | `fix(backend/arm64): guard FrameAddr DCE and move test helper` — upstream compiler/backend/linker/tooling change (`backend/arm64`); not in `bv2emit`. |
| 113 | `15fc389` | `#15031` | Skipped | `fix(linker/macho): validate build-version size and entryoff` — `linker/macho` `LC_BUILD_VERSION`/`LC_MAIN` verifier checks; native linker not in `bv2emit`. |
| 114 | `b730837` | `#15118` | Skipped | `fix(bawk2): wrap negative srand seeds and share win null check` — `apps/bawk2` negative `srand` wrapping and `st_is_win_null`; `bv2_ir_v2` AWK emits pure `BEGIN` arithmetic with no `srand` or `/dev/null`. |
| 115 | `50e57a3` | `#15135` | Skipped | `test(http): deduplicate reactor stream tests` — upstream test suite edit (`http`); not in `bv2emit`. |
| 116 | `4dbbc22` | `#15052` | Skipped | `feat(bbtool): accept --cuda-feature=+ptxNN for nvptx64 -S` — upstream compiler/backend/linker/tooling change (`bbtool`); not in `bv2emit`. |
| 117 | `e453197` | `#14995` | Skipped | `fix(llvm): skip library image dlopen pin on Apple apps` — upstream compiler/backend/linker/tooling change (`llvm`); not in `bv2emit`. |
| 118 | `edfa41e` | `#15048` | Skipped | `fix(cli): mark sanitizer flag conflicts as refusals` — upstream compiler/backend/linker/tooling change (`cli`); not in `bv2emit`. |
| 119 | `df0022b` | `#15042` | Skipped | `perf(llvm): lower UnwindBegin and UnwindEnd as i32` — upstream runtime/compiler perf optimization (`llvm`); not in `bv2emit`. |
| 120 | `91eb6f8` | `#15161` | Skipped | `fix(dtls.awslc): prevent wincrypt.h macro collisions on windows` — upstream net/crypto/protocol package (`dtls.awslc`); not in `bv2emit`. |
| 121 | `1ec2d61` | `#15137` | Skipped | `feat(brotli): support encoder qualities 7..=9` — upstream std/pkg library (`brotli`); not in `bv2emit`. |
| 122 | `a4c6ba8` | `#15001` | Skipped | `refactor(linker/macho): reuse starts_with and move test fns` — upstream internal refactor (`linker/macho`); not in `bv2emit`. |
| 123 | `a18a469` | `#15055` | Skipped | `fix(linker/wasm): guard global reloc and verifier checks` — `linker/wasm` `GLOBAL_INDEX_I32` and verifier checks; `bv2emit` emits text WAT only. |
| 124 | `889e23c` | `#15059` | Skipped | `fix(linker/core): reject overlapping and invalid group atoms` — `linker/core` section-group atom bounds and GC dedup; native linker not in `bv2emit`. |
| 125 | `280870c` | `#15045` | Skipped | `refactor(backend/opt): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `backend/opt`; not in `bv2emit`. |
| 126 | `2c2160e` | `#15033` | Skipped | `refactor(linker/incr): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `linker/incr`; not in `bv2emit`. |
| 127 | `4b40296` | `#15056` | Skipped | `refactor(linker/ar): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `linker/ar`; not in `bv2emit`. |
| 128 | `2c10aeb` | `#15063` | Skipped | `feat(backend/x64): add Windows x64 MSVC ABI and TPDE support` — Windows x64 MSVC ABI and TPDE backend; `bv2_ir_v2` `x86_64_asm` stays locked to SysV64 leaf assembly (no COFF64 writer or TPDE). |
| 129 | `602a094` | `#14957` | Skipped | `fix(std.rt): call Darwin pthread stack bounds directly` — upstream component (`std.rt`); not applicable to `bv2emit`. |
| 130 | `f36dd9c` | `#15115` | Skipped | `feat(new): add package-reuse guidance to starter AGENTS.md` — upstream compiler/backend/linker/tooling change (`new`); not in `bv2emit`. |
| 131 | `ebe8bc2` | `#15155` | Skipped | `refactor(syntax): split BatchSolver out of surface/companion` — upstream internal refactor (`syntax`); not in `bv2emit`. |
| 132 | `82693b5` | `#15163` | Skipped | `test(drive): bump fake update version above CalVer` — upstream test suite edit (`drive`); not in `bv2emit`. |
| 133 | `20368c2` | `#15151` | Skipped | `test(ui/inspect): split layout_lint_tests.blood into 4 files` — upstream test suite edit (`ui/inspect`); not in `bv2emit`. |
| 134 | `9db5a8c` | `#15069` | Skipped | `fix(query): wake warm barriers and await suspect Check/Unit` — upstream compiler/backend/linker/tooling change (`query`); not in `bv2emit`. |
| 135 | `c7dcf39` | `#15046` | Skipped | `refactor(backend): mark internal items priv in 4 packages` — Blood visibility narrowing (`pub` -> `priv`) in `backend`; not in `bv2emit`. |
| 136 | `700cc28` | `#14752` | Skipped | `fix(backend/ll): tighten scalar, GEP, slot, and lifetime import` — `backend/ll/import` LLVM IR importer validation; `bv2emit` emits text LLVM IR and does not import LLVM IR. |
| 137 | `62c5a38` | `#15047` | **Ported** | `fix(tools/bb): catch case-folded and aliased output collisions` — added `shadow_workspace.{host_path_case_folds,check_export_collisions}` rejecting ASCII case-folded and flat `generated/` basename collisions before writes in `build_and_export`. |
| 138 | `a189613` | `#14990` | Skipped | `perf(query): parallelize Writer flush on wide-block bytes` — upstream runtime/compiler perf optimization (`query`); not in `bv2emit`. |
| 139 | `409222c` | `#15034` | Skipped | `fix(backend/codegen): bound zero-fill via Image.append_zeros` — `backend/obj` `Image.append_zeros` bounds; `bv2emit` has no binary object `Image` builder. |
| 140 | `1fb7911` | `#15156` | Skipped | `fix(bsqlite): match SQLite 3.55.0 round, json1 NUL, and %g` — `pkg/bsqlite` SQLite 3.55.0 `round()`/JSON1 NUL/`%g` parity; `bv2emit` has no SQLite engine. |
| 141 | `6afa675` | `#15148` | Skipped | `test(mcp): deduplicate oauth tests` — upstream test suite edit (`mcp`); not in `bv2emit`. |
| 142 | `87fa76d` | `#15068` | Skipped | `fix(pty): skip empty PATH segments in POSIX exec_with_path` — `pkg/pty/pty.c` empty POSIX `PATH` segment skip; `bv2emit` uses Python stdlib / `shutil.which` only. |
| 143 | `8bd5805` | `#13700` | Skipped | `fix(check): drop result-annotation hint on unreachable params` — upstream compiler/backend/linker/tooling change (`check`); not in `bv2emit`. |
| 144 | `b12a151` | `#14865` | Skipped | `fix(lsp): resolve Windows paths to stored casing` — `blood lsp` Windows physical-casing path resolver; `bv2emit` has no LSP server. |
| 145 | `57e0dc2` | `#15109` | Skipped | `perf(llvm): emit range(i64 0, hi) on slice length params` — upstream runtime/compiler perf optimization (`llvm`); not in `bv2emit`. |
| 146 | `421b54d` | `#15173` | Skipped | `refactor(emit): rename CONDUCT_MAX_WIDTH and conduct_width` — upstream internal refactor (`emit`); not in `bv2emit`. |
| 147 | `8d838fb` | `#14940` | Skipped | `fix(cfg): allow indexed places in block_expand aliases` — upstream compiler/backend/linker/tooling change (`cfg`); not in `bv2emit`. |
| 148 | `61d8d13` | `#14851` | Skipped | `fix(link,query,emit): narrow step_cone for rt hook firewalls` — upstream compiler/backend/linker/tooling change (`link,query,emit`); not in `bv2emit`. |
| 149 | `fb7ba84` | `#15101` | Skipped | `perf(bsqlite): skip ORDER BY subqueries on point lookups` — upstream runtime/compiler perf optimization (`bsqlite`); not in `bv2emit`. |
| 150 | `05839e0` | `#15170` | Skipped | `refactor(backend/opt): mark internal PGO items priv` — Blood visibility narrowing (`pub` -> `priv`) in `backend/opt`; not in `bv2emit`. |
| 151 | `fd2cb92` | `#15027` | Skipped | `fix(backend/x64): reject short zero Vconst` — `backend/x64` short zero `Vconst` check; not in `bv2emit`. |
| 152 | `5617565` | `#15061` | Skipped | `refactor(rewrite): share PlannedFile stage order and unshifting` — upstream internal refactor (`rewrite`); not in `bv2emit`. |
| 153 | `f8de73a` | `#14844` | Skipped | `fix(check): peel read Self views in trait dispatch` — upstream compiler/backend/linker/tooling change (`check`); not in `bv2emit`. |
| 154 | `4b7ad1f` | `#15113` | Skipped | `fix(pkg): add actionable --caps hint on pkg add exit-3 refusal` — upstream compiler/backend/linker/tooling change (`pkg`); not in `bv2emit`. |
| 155 | `2322b27` | `#15008` | Skipped | `refactor(store_v2): pass ContentHash to Forest.body, clear lint` — upstream internal refactor (`store_v2`); not in `bv2emit`. |
| 156 | `42ef39f` | `#15174` | Skipped | `perf(query): cluster canonical cold task ordinals via BFS` — upstream runtime/compiler perf optimization (`query`); not in `bv2emit`. |
| 157 | `f72187e` | `#15134` | Skipped | `refactor(linker): extract linker.host package from tools/bld` — upstream internal refactor (`linker`); not in `bv2emit`. |
| 158 | `42782cc` | `#15182` | Skipped | `docs(pg): clarify SslMode.Prefer fallback and Require checks` — docs-only upstream edit (`pg`); not in `bv2emit`. |
| 159 | `f1f915e` | `#15180` | Skipped | `fix(tasks): borrow TaskSlot as view in task_slot_cell` — upstream compiler/backend/linker/tooling change (`tasks`); not in `bv2emit`. |
| 160 | `8d67688` | `#15143` | Skipped | `perf(drive): reuse std overlay for pre-check show and map` — upstream runtime/compiler perf optimization (`drive`); not in `bv2emit`. |
| 161 | `8114023` | `#15162` | Skipped | `perf(drive): read single verified std.pack frames on demand` — upstream runtime/compiler perf optimization (`drive`); not in `bv2emit`. |
| 162 | `483c7b2` | `#15147` | Skipped | `docs(security): align SECURITY.md with pluggable crypto.Crypto and tls.Tls` — docs-only upstream edit (`security`); not in `bv2emit`. |
| 163 | `c370619` | `#15190` | Skipped | `refactor(query): mark ebr, graph, and lane structs priv` — Blood visibility narrowing (`pub` -> `priv`) in `query`; not in `bv2emit`. |
| 164 | `1bf9653` | `#15191` | Skipped | `perf(query): index close demotion slots and hold cap=0 block` — upstream runtime/compiler perf optimization (`query`); not in `bv2emit`. |
| 165 | `c9c7dfc` | `#15207` | Skipped | `refactor(drive): drop retired codename from test_run strings` — upstream internal refactor (`drive`); not in `bv2emit`. |
| 166 | `a6031d5` | `#15212` | Skipped | `refactor(store_v2): split loading out of backing.blood` — upstream internal refactor (`store_v2`); not in `bv2emit`. |
| 167 | `1b262ef` | `#15035` | Skipped | `feat(rewrite): migrate @derive traits and drop collisions` — upstream compiler/backend/linker/tooling change (`rewrite`); not in `bv2emit`. |
| 168 | `45e6c0f` | `#15164` | Skipped | `test(git): deduplicate index tests` — upstream test suite edit (`git`); not in `bv2emit`. |
| 169 | `16678c3` | `#15184` | Skipped | `test(http): deduplicate uring reactor tests` — upstream test suite edit (`http`); not in `bv2emit`. |
| 170 | `2f704d3` | `#15167` | Skipped | `perf(text): keep short non-ascii case results inline` — upstream runtime/compiler perf optimization (`text`); not in `bv2emit`. |
| 171 | `0e29f79` | `#15168` | Skipped | `fix(verify): fix graph depth and folded partial mermaid notes` — upstream compiler/backend/linker/tooling change (`verify`); not in `bv2emit`. |
| 172 | `28f29b4` | `#15185` | Skipped | `perf(parquet): pre-encode row-group metadata in Writer` — upstream runtime/compiler perf optimization (`parquet`); not in `bv2emit`. |
| 173 | `33e4c41` | `#15186` | Skipped | `perf(mcp/http): index legacy session expiry and streams` — upstream runtime/compiler perf optimization (`mcp/http`); not in `bv2emit`. |
| 174 | `7bc4dac` | `#15203` | Skipped | `refactor(backend/ll): mark internal struct fields priv` — Blood visibility narrowing (`pub` -> `priv`) in `backend/ll`; not in `bv2emit`. |
| 175 | `50f71e4` | `#15204` | Skipped | `refactor(backend/obj): mark internal items priv` — Blood visibility narrowing (`pub` -> `priv`) in `backend/obj`; not in `bv2emit`. |
| 176 | `f96076f` | `#15205` | Skipped | `refactor(linker/driver): mark internal struct fields priv` — Blood visibility narrowing (`pub` -> `priv`) in `linker/driver`; not in `bv2emit`. |
| 177 | `dc13cb1` | `#15216` | Skipped | `perf(query): outline owned-row load in sigs_view_try_load_row` — upstream runtime/compiler perf optimization (`query`); not in `bv2emit`. |
| 178 | `7628dd5` | `#15233` | Skipped | `test(query): cover pinned-root BFS clustering and fix docs` — upstream test suite edit (`query`); not in `bv2emit`. |
| 179 | `4dcd717` | `#15235` | Skipped | `test(drive): align view-field derive test with depth cap` — upstream test suite edit (`drive`); not in `bv2emit`. |
| 180 | `803814d` | `#15175` | Skipped | `feat(lint): expand retired_codename_prefix to codename tokens` — upstream compiler/backend/linker/tooling change (`lint`); not in `bv2emit`. |
| 181 | `6673671` | `#15222` | Skipped | `fix(bdev): reject new fragments for pending releases` — upstream compiler/backend/linker/tooling change (`bdev`); not in `bv2emit`. |
| 182 | `f87c22d` | `#15223` | Skipped | `refactor(tools/bld): mark internal struct fields priv` — Blood visibility narrowing (`pub` -> `priv`) in `tools/bld`; not in `bv2emit`. |
| 183 | `a3c9b90` | `#15224` | Skipped | `refactor(tools/bbtool): mark bench command helpers priv` — Blood visibility narrowing (`pub` -> `priv`) in `tools/bbtool`; not in `bv2emit`. |
| 184 | `97a05d8` | `#15226` | Skipped | `fix(backend/x64): guard Vconst index in vector matchers` — `backend/x64` `Vconst` index bounds check; not in `bv2emit`. |
| 185 | `ed83c93` | `#15232` | Skipped | `refactor(drive,runner): drop retired codename from messages` — upstream internal refactor (`drive,runner`); not in `bv2emit`. |
| 186 | `be4a20e` | `#15236` | Skipped | `fix(pg): poll non-blocking startup and latch COPY row count` — upstream database package (`pg`); not in `bv2emit`. |
| 187 | `0349e79` | `#15245` | Skipped | `refactor(query): use STD_BYTES_ORIGIN in insert_collected_head` — upstream internal refactor (`query`); not in `bv2emit`. |
| 188 | `86b15c1` | `#15225` | Skipped | `refactor(backend/opt): move test-only pgo_apply to tests` — upstream internal refactor (`backend/opt`); not in `bv2emit`. |
| 189 | `182057e` | `#15229` | Skipped | `fix(llvm,wasm): avoid v128 inline asm in simd128 shift barrier` — LLVM 20.1.2 `wasm32` SIMD128 `v128` inline-asm shift barrier (`@llvm.wasm.swizzle`); `bv2_ir_v2` emits scalar text WAT only. |
| 190 | `6ca07c5` | `#15192` | Skipped | `perf(ui): retain bounded omitted memos and reuse Grid layouts` — upstream runtime/compiler perf optimization (`ui`); not in `bv2emit`. |
| 191 | `dc09b8e` | `#15178` | Skipped | `fix(bsqlite): match SQLite 3.55.0 PRAGMA introspection` — `pkg/bsqlite` SQLite 3.55.0 `PRAGMA` introspection; not in `bv2emit`. |
| 192 | `3e11e75` | `#15248` | Skipped | `refactor(query): tighten close demotion index and HeldBlobBlock` — upstream internal refactor (`query`); not in `bv2emit`. |
| 193 | `683f09b` | `#15119` | Skipped | `fix(sql): reject bound values inside quotes and comments` — `pkg/sql` query builder bound-parameter quote/comment guard; `bv2emit` emits literal `SELECT`/`WITH` SQL with no bound-value holes. |
| 194 | `5eb4555` | `#15159` | Skipped | `fix(lint): probe anchored absolute directory targets` — `blood lint` anchored absolute directory target probing; `bv2emit` has no `blood-lint.json` walker. |
| 195 | `43d77fc` | `#15244` | Skipped | `docs(backend): update dedup_rodata_luts_remap in ARCHITECTURE` — docs-only upstream edit (`backend`); not in `bv2emit`. |
| 196 | `10668df` | `#15249` | Skipped | `docs(linker/ar): state 4096-byte member name limit in docs` — docs-only upstream edit (`linker/ar`); not in `bv2emit`. |
| 197 | `013f7b9` | `#15251` | Skipped | `fix(backend): cap FrameAddr depth at MAX_FRAME_ADDR_DEPTH` — `backend/ir` `MAX_FRAME_ADDR_DEPTH = 256`; `bv2_ir_v2` has no `FrameAddr`/`llvm.frameaddress` IR node or emitter (no speculative bloat). |
| 198 | `552c1cc` | `#14236` | Skipped | `fix(drive_core,emit): record mid-stage RSS peaks in profile` — upstream compiler/backend/linker/tooling change (`drive_core,emit`); not in `bv2emit`. |
| 199 | `90efd96` | `#14901` | Skipped | `fix(emit,link): disable Apple clang 21 constraint elimination` — Apple clang 21 `ConstraintEliminationPass` workaround; `bv2emit` is Python codegen with no Apple clang driver. |
| 200 | `2f8e222` | `#15219` | Skipped | `fix(query): allow std.sys file advice in user layers` — upstream compiler/backend/linker/tooling change (`query`); not in `bv2emit`. |
| 201 | `3f57c01` | `#15250` | Skipped | `refactor(query): rename ConductFault to StageFault` — upstream internal refactor (`query`); not in `bv2emit`. |
| 202 | `01e26e9` | `#15253` | Skipped | `refactor(query): mark writer and ready-queue structs priv` — Blood visibility narrowing (`pub` -> `priv`) in `query`; not in `bv2emit`. |

## Wave N9 Commit Ledger (`01e26e9597d0..c69647847651`, 9 commits)

Every commit in `anomalyco/blood` `01e26e9597d0fa5f31b799b563dcc3cc8ca858d2..c6964784765195d7b107315b782e78f0e73bb0f3` (ordered oldest → newest) is classified below: **1 Ported**, **0 Already-solved**, **8 Skipped**. Upstream `LICENSE` (MIT, Copyright (c) 2026 Anomaly) verified unchanged.

| # | Commit | PR | Status | Subject & Concise Technical Reason |
|---:|---|---|---|---|
| 001 | `286d010` | `#15252` | **Ported** | `fix(backend/ll): reject duplicate types and cap const inits` — clean-room ported cumulative constant initializer byte cap (`MAX_CONST_INIT_BYTES = MAX_IR_BYTES`) into `bv2_ir_v2._validate_doc_dict` (duplicate struct/enum/constant names already rejected) and added duplicate struct/field/function rejection plus dict-type guards in `bv2ir_v2.validate_ir_v2`; LLVM IR importer (`backend/ll/import`) itself not in `bv2emit`. |
| 002 | `a79974d` | `#15206` | Skipped | `fix(linker/driver): share incremental preflight with session` — `linker/driver/incr` ELF/Mach-O `IncrSession` preflight ordering (`options_hash` vs `options.limits`, `x86_isa_needed`); no incremental native linker in `bv2emit`. |
| 003 | `a066c2b` | `#15242` | Skipped | `fix(verify): deduplicate liveness SCC count across passes` — `pkg/verify/liveness.blood` Tarjan SCC deduplication across multiple temporal properties; no temporal liveness prover in `bv2emit`. |
| 004 | `bcc3388` | `#15239` | Skipped | `test(mcp): deduplicate http live tests` — upstream `pkg/mcp/http/live_tests.blood` test helper dedup; not in `bv2emit`. |
| 005 | `a6af8e7` | `#15241` | Skipped | `test(s3): deduplicate transfer tests` — upstream `pkg/s3/transfer/transfer_tests.blood` test helper dedup; not in `bv2emit`. |
| 006 | `c16e388` | `#15234` | Skipped | `fix(ui/ios): suppress Liquid Glass under Increase Contrast` — `pkg/ui/ios` Objective-C UIKit chrome; not in `bv2emit`. |
| 007 | `dd4d09b` | `#15202` | Skipped | `fix(rewrite): overlay deferred legs and match child pkg owners` — `compiler/drive/cli/rewrite` multi-hop release migration overlay and `PKG_CATALOG` child-pkg matching; not in `bv2emit`. |
| 008 | `643d3d1` | `#14997` | Skipped | `refactor(compiler): split find, lsp, rewrite, and runner pkgs` — upstream compiler package split and `LIBLLVM_RECIPE` `"25" -> "26"` bump; not in `bv2emit`. |
| 009 | `c696478` | `#15261` | Skipped | `fix(query): validate owned sig row before recording provenance` — `compiler/query/stage/sig/view.blood` `SigsView` validate-then-mutate ordering; no `SigsView` query engine in `bv2emit`. |

> Live `refs/heads/dev` note at audit time: upstream moved 1 commit past `c69647847651` to `6f1c0cd75158c35e482af36df8eb8954d50ce927` (`test(ui/linux): split linux_shell_tests.blood into 11 files (#15258)` — pure test-file split in `pkg/ui/`, not applicable to `bv2emit`, `LICENSE` unchanged). Wave N9 target remains pinned at `c6964784765195d7b107315b782e78f0e73bb0f3`.

## New Modules

- **`tools/bv2emit/bv2_ir_v2.py` (`NXH-OSS-03`):** Rich IR v2 supporting `struct` records (including 0-field unit structs), tagged `enum` variants (with static edge pruning), fuel-bounded `while`/`for` loops (`<= 1_000_000`), checked `Scalar.range` casts, finite IEEE-754 float ops, `wasm32`-safe `u8`/`u16` narrow shifts, UTF-8 string constants, transparent C wrappers, content-addressed bundle pack/verify, and `@generated sha256:<hex>` stamps (`adapter_stamp.py` / `BV2-ENT-19`), transpiling to all **20 canonical `BV2-IR` targets** (`rust`, `rust_nostd`, `c`, `c_freestanding`, `cpp`, `go`, `ts`, `python`, `java`, `csharp`, `zig`, `wgsl`, `sql`, `powershell`, `wat`, `glsl`, `llvm_ir`, `sh`, `awk`, `x86_64_asm`) plus `js` legacy alias. (Coexists alongside legacy `bv2ir_v2.py`.)
- **`tools/bv2emit/bv2_gui_wizard.py` (`NXH-CON-08`):** `<1s` read-only JSON GUI wizard descriptor returning `detected_stacks`, `license_posture` (with GPL/AGPL copyleft boundary flag), `tier0_commands`, `CCR-3` pickers, and `verification_handoff` carrying the honest `"sandbox_verified_only"` badge.

## Verification Command

```powershell
Set-Location projects/bloodv2
python -m unittest tools/bv2emit/test_bv2_ir_v2_all20_and_89c3c31.py tools/bv2emit/test_bv2_ir_v2_and_wizard.py tools/bv2emit/test_upstream_11193cb_sync.py tools/bv2emit/test_upstream_01e26e9_sync.py tools/bv2emit/test_upstream_c696478_sync.py
python -m unittest discover -s tools/bv2emit -p "test_*.py"
```
