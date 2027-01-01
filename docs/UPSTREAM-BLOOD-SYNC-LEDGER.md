# Upstream `anomalyco/blood` Selective Sync Ledger (`bloodv2`)

Selective clean-room sync of security, Windows path hygiene, sharding, and IR safety rules into `projects/bloodv2/tools/bv2emit/`.

| Upstream Ref | Area | Implementation | Key Invariant |
|---|---|---|---|
| `#14329` | Windows bare drive-prefix path join safety | `workspace_setup.is_bare_drive_prefix`, `normalize_drive_root`, `safe_join_path`; `shadow_workspace._safe_child` | `C:` / `A:` normalize to `C:\` / `A:\`; relative drive-qualified paths rejected (`CWE-22`) |
| `#14391` | `os.lstat` symlink & junction refusal | `workspace_setup.is_symlink_or_reparse`, `refuse_if_symlink`; enforced during bootstrap, `detect_workspace`, `emit_starter_bundle`, and `_safe_child` component walks | Never follow symlinks/reparse junctions (`CWE-59`) |
| `#14324` | Corpus harness sharding & latency ranking | `run_corpus_wave4_roundtrip.py` `--shard i/N` (`parse_shard_spec`, `select_shard`) and `--slowest K` (`slowest_k`) | Disjoint complete partition across `1/N..N/N`, deterministic top-K slowest reporting |
| `#14309` | Checked `Scalar.range` casts | `bv2_ir_v2.py` (`bv2_range_cast` across all 8 targets) | Runtime `[min, max]` validation; rejects silent narrowing |
| `#14331` | Finite IEEE-754 float guards | `bv2_ir_v2.py` (`bv2_finite_f64` across all 8 targets) | Rejects `NaN`/`±Inf` on operands, div-by-zero, and results |
| `#14315` | `wasm32`-safe `u8`/`u16` narrow shift masks | `bv2_ir_v2.py` (`bv2_narrow_shift_u8`, `bv2_narrow_shift_u16`) | Masks shift amount (`& 7` / `& 15`) and result (`& 0xFF` / `& 0xFFFF`) |
| `#14305` | Transparent C wrapper rules | `bv2_ir_v2.py` (`c_wrapper` validator + `extern "C"` / `#[unsafe(no_mangle)] pub extern "C"`) | Enforces `abi="c"`, `transparent=true`, no varargs/heap allocation |

## New Modules

- **`tools/bv2emit/bv2_ir_v2.py` (`NXH-OSS-03`):** Rich IR v2 supporting `struct` records, tagged `enum` variants, fuel-bounded `while`/`for` loops (`<= 1_000_000`), checked `Scalar.range` casts, finite IEEE-754 float ops, `wasm32`-safe `u8`/`u16` narrow shifts, UTF-8 string constants, and transparent C wrappers, transpiling to **C, C++, Rust, Go, Python, JS/TS, C#, and Java**. (Coexists alongside legacy `bv2ir_v2.py`.)
- **`tools/bv2emit/bv2_gui_wizard.py` (`NXH-CON-08`):** `<1s` read-only JSON GUI wizard descriptor returning `detected_stacks`, `license_posture` (with GPL/AGPL copyleft boundary flag), `tier0_commands`, `CCR-3` pickers, and `verification_handoff` carrying the honest `"sandbox_verified_only"` badge.

## Verification Command

```powershell
Set-Location projects/bloodv2
python -m unittest discover -s tools/bv2emit -p "test_*.py"
```
