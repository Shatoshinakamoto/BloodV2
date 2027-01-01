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

Upstream sync window extended from `c90b6a8875f0 -> 89c3c313f967` (`#14671`, `#14678`, `#14566`, `#14529`, `#14664`).

## New Modules

- **`tools/bv2emit/bv2_ir_v2.py` (`NXH-OSS-03`):** Rich IR v2 supporting `struct` records (including 0-field unit structs), tagged `enum` variants (with static edge pruning), fuel-bounded `while`/`for` loops (`<= 1_000_000`), checked `Scalar.range` casts, finite IEEE-754 float ops, `wasm32`-safe `u8`/`u16` narrow shifts, UTF-8 string constants, transparent C wrappers, content-addressed bundle pack/verify, and `@generated sha256:<hex>` stamps (`adapter_stamp.py` / `BV2-ENT-19`), transpiling to all **20 canonical `BV2-IR` targets** (`rust`, `rust_nostd`, `c`, `c_freestanding`, `cpp`, `go`, `ts`, `python`, `java`, `csharp`, `zig`, `wgsl`, `sql`, `powershell`, `wat`, `glsl`, `llvm_ir`, `sh`, `awk`, `x86_64_asm`) plus `js` legacy alias. (Coexists alongside legacy `bv2ir_v2.py`.)
- **`tools/bv2emit/bv2_gui_wizard.py` (`NXH-CON-08`):** `<1s` read-only JSON GUI wizard descriptor returning `detected_stacks`, `license_posture` (with GPL/AGPL copyleft boundary flag), `tier0_commands`, `CCR-3` pickers, and `verification_handoff` carrying the honest `"sandbox_verified_only"` badge.

## Verification Command

```powershell
Set-Location projects/bloodv2
python -m unittest tools/bv2emit/test_bv2_ir_v2_all20_and_89c3c31.py tools/bv2emit/test_bv2_ir_v2_and_wizard.py
python -m unittest discover -s tools/bv2emit -p "test_*.py"
```
